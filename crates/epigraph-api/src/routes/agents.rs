//! Agent endpoints.
//!
//! # Tenancy: 6 of this file's 15 raw-pool sites are converted
//!
//! Conversion shard 6. `get_agent_reputation` (2 sites) and `agent_claims`
//! (3 sites) each serve their whole request on one viewer-stamped connection
//! from [`AppState::read_as`].
//!
//! **Only 3 of those 5 sites change what a caller can see, and the split is
//! stated rather than averaged.** The `AgentRepository::get_by_id` site in each
//! handler narrows nothing: `agents` carries RLS, but migration 077 section 9
//! creates `agents_identity FOR SELECT TO PUBLIC USING (true)` on it and says
//! why. The `ClaimRepository::get_by_agent` and the two
//! `EdgeRepository::*_claims_attributed_to` sites read `claims` and `edges`,
//! both FORCEd and both viewer-spliced, and those are the reads the stamp bears
//! on. An earlier classification filed this whole file as convertible-and-inert;
//! that is right about `get_agent`/`list_agents` and wrong about these five.
//!
//! NOT converted, with the blocker named per handler:
//! * `create_agent`, `update_agent` — WRITE. [`AppState::read_as`] is read-only,
//!   and a write routed through a `ScopedRead` type-checks and is then rolled
//!   back on drop under `SessionGucMode::Transaction`. Owner is
//!   `ScopedPool::begin_as` plus `Viewer::splice_write`.
//! * `list_agents` (4 sites) — `AgentRepository::list*` / `count*` take a
//!   `&PgPool` and read only `agents`, which is `USING (true)`, so stamping
//!   them would narrow nothing. Since backlog 761c2b05 both `get_agent` and
//!   `list_agents` take a `Viewer` and null `orcid` / `ror_id` for a profile
//!   the caller may not see and, since the human-identity rule (migration
//!   309), `display_name` for a human the caller may not see named, through
//!   `epigraph_db::AgentDisclosureRepository::disclosure` on a
//!   [`AppState::read_as`] connection (the decision reads the stamp);
//!   `get_agent`'s one row read moved onto that connection too.
//!   `list_agents`' `?public_key=` lookup (backlog 8946be59) reads its one row
//!   on that connection as well and applies the same profile redaction.
//!
//! `viewer_route_table_lint.rs`'s `FAIL_OPEN_SCOPE_SITES`,
//! `AUTH_OPTIONAL_PROVENANCE_SITES` and `AUTH_OPTIONAL_WRITE_SITES` rows for
//! this file all sit in the write handlers above and are unchanged.
//!
//! [`AppState::read_as`]: crate::AppState::read_as

use axum::{
    extract::{Path, Query, State},
    Json,
};
use epigraph_core::{Agent, AgentId};
#[cfg(feature = "db")]
use epigraph_db::{
    AgentDisclosureRepository, AgentProfileRepository, AgentRepository, ClaimRepository,
    EdgeRepository, OAuthClientRepository,
};
#[cfg(feature = "db")]
use epigraph_engine::reputation::{ClaimOutcome, ReputationCalculator};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

use crate::middleware::bearer::ViewerExtractor;
use crate::routes::claims::{ClaimResponse, PaginatedResponse};
use crate::services::ValidationService;
use crate::{errors::ApiError, state::AppState};

// =============================================================================
// CONSTANTS
// =============================================================================

/// Truth value below which a claim is considered refuted by strong counter-evidence.
/// Used when converting claims to `ClaimOutcome` for reputation calculation.
const REFUTATION_THRESHOLD: f64 = 0.2;

// =============================================================================
// PUBLIC KEY CONSTANTS
// =============================================================================

/// Length of a hex-encoded Ed25519 public key (32 bytes = 64 hex characters)
#[cfg(test)]
const ED25519_PUBLIC_KEY_HEX_LENGTH: usize = 64;

/// Length of an Ed25519 public key in bytes
const ED25519_PUBLIC_KEY_BYTE_LENGTH: usize = 32;

/// Request to create a new agent
#[derive(Deserialize)]
pub struct CreateAgentRequest {
    /// Ed25519 public key (hex-encoded, 64 chars for 32 bytes)
    pub public_key: String,
    /// Optional display name
    pub display_name: Option<String>,
    /// PROV-O labels (e.g., "person", "organization", "software_agent")
    #[serde(default)]
    pub labels: Option<Vec<String>>,
    /// ORCID identifier for person-type agents
    #[serde(default)]
    pub orcid: Option<String>,
    /// ROR identifier for organization-type agents
    #[serde(default)]
    pub ror_id: Option<String>,
    /// Arbitrary JSONB properties (methodology, affiliation metadata, etc.)
    #[serde(default)]
    pub properties: Option<serde_json::Value>,
    /// Ask for an OAuth login for the new agent (backlog 2f87eb08). Default
    /// `false`: registering an agent records an identity and provisions NO
    /// client. With `true`, the new agent gets an `agent` client whose
    /// `client_id` is its public key: ACTIVE with the agent provision scopes
    /// when the caller holds `claims:admin`, otherwise PENDING with none
    /// granted, as `/oauth/register`'s agent arm registers it.
    #[serde(default)]
    pub login: bool,
    /// What `public_key` is: `ed25519` (the default, a real signature
    /// verifier) or `seed-derived`, a key derived from a PUBLIC seed (an
    /// author's name, a DOI) whose private half anyone can compute. A
    /// `seed-derived` agent only NAMES someone: it is stored so that no
    /// verifier accepts its key (migration 230, backlog 57943a39), and it gets
    /// no OAuth client. Declaring it on an existing key changes nothing.
    #[serde(default)]
    pub key_kind: Option<String>,
    /// Required with `key_kind: "seed-derived"`: the hex Ed25519 signature,
    /// under `public_key`, of
    /// `epigraph_crypto::key_kind_declaration_message("seed-derived", key)`.
    /// The declaration is permanent, so the caller must prove it holds the
    /// key: otherwise anyone with `agents:write` could declare another
    /// party's not yet registered key and lock its holder out.
    #[serde(default)]
    pub key_kind_proof: Option<String>,
}

/// Agent response structure
#[derive(Serialize, Debug)]
pub struct AgentResponse {
    pub id: Uuid,
    pub display_name: Option<String>,
    pub public_key: String, // hex-encoded Ed25519 public key
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub labels: Vec<String>,
    pub orcid: Option<String>,
    pub ror_id: Option<String>,
    /// On `GET /api/v1/agents/:id` of a registered human: the document ingest
    /// author records an admin linked to it (migration 371), each
    /// `{agent_id, display_name, link_id}`, shown only to a reader the human
    /// is named to. Omitted when empty, and on every other route.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub linked_identities: Vec<LinkedIdentityResponse>,
}

/// One author record linked to a human (migration 371), as
/// [`AgentResponse::linked_identities`] lists it.
#[derive(Serialize, Debug, Clone)]
pub struct LinkedIdentityResponse {
    pub agent_id: Uuid,
    pub display_name: Option<String>,
    pub link_id: Uuid,
}

/// Agent reputation response
#[derive(Serialize, Debug)]
pub struct AgentReputationResponse {
    pub agent_id: Uuid,
    pub display_name: Option<String>,
    pub reputation_score: f64,
    pub total_claims: usize,
    pub verified_claims: usize,
    pub claim_age_days_avg: f64,
}

impl From<Agent> for AgentResponse {
    fn from(agent: Agent) -> Self {
        Self {
            id: agent.id.into(),
            display_name: agent.display_name,
            public_key: hex::encode(agent.public_key),
            created_at: agent.created_at,
            labels: agent.labels,
            orcid: agent.orcid,
            ror_id: agent.ror_id,
            linked_identities: Vec::new(),
        }
    }
}

/// Query parameters for agent listing with optional label filter
#[derive(Deserialize, Debug)]
pub struct AgentListParams {
    #[serde(default = "default_agent_list_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
    /// Filter agents by PROV-O label (person, organization, software_agent, instrument)
    pub label: Option<String>,
    /// Exact Ed25519 public key (64 hex characters, either case). When set,
    /// the response holds the one agent with that key, or none: `total` is 0
    /// or 1. ANDed with `label` when both are given. A malformed key is a 400.
    pub public_key: Option<String>,
}

fn default_agent_list_limit() -> i64 {
    20
}

/// Parse and validate a hex-encoded Ed25519 public key.
///
/// Delegates to `ValidationService::parse_public_key` for centralized validation.
///
/// # Arguments
/// * `hex_key` - The hex-encoded public key string (must be 64 characters)
///
/// # Returns
/// * `Ok([u8; 32])` - The decoded 32-byte public key
/// * `Err(ApiError::ValidationError)` - If the key is invalid
///
/// # Example
/// ```rust,ignore
/// let key = parse_public_key("0".repeat(64).as_str())?;
/// assert_eq!(key.len(), 32);
/// ```
fn parse_public_key(hex_key: &str) -> Result<[u8; ED25519_PUBLIC_KEY_BYTE_LENGTH], ApiError> {
    ValidationService::parse_public_key(hex_key)
}

/// Standard harvester-level scopes for an agent OAuth client provisioned on an
/// explicit login request. These allow the agent to read/write claims, edges,
/// and evidence.
///
/// Re-exported from `epigraph_core::canonical_scopes` (identical contents) so
/// this is no longer one of three divergent private grant lists. It is
/// deliberately NOT `read_write_scopes()` — see the constant's doc comment.
#[cfg(feature = "db")]
const AGENT_DEFAULT_SCOPES: &[&str] = epigraph_core::canonical_scopes::AGENT_PROVISION_SCOPES;

/// Refuse a `key_kind` declaration whose proof of possession is missing or
/// does not verify under `public_key` (backlog 57943a39). See
/// [`CreateAgentRequest::key_kind_proof`].
#[cfg(feature = "db")]
fn check_key_kind_proof(
    public_key: &[u8; 32],
    kind: &str,
    proof_hex: Option<&str>,
) -> Result<(), ApiError> {
    let refuse = |reason: &str| ApiError::ValidationError {
        field: "key_kind_proof".to_string(),
        reason: format!(
            "{reason}: declaring key_kind {kind:?} requires the hex Ed25519 signature, under \
             public_key, of key_kind_declaration_message({kind:?}, public_key)"
        ),
    };
    let Some(proof_hex) = proof_hex else {
        return Err(refuse("missing proof of possession"));
    };
    let proof: [u8; 64] = hex::decode(proof_hex)
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| refuse("the proof is not a hex-encoded 64-byte signature"))?;
    let message = epigraph_crypto::key_kind_declaration_message(kind, public_key);
    if epigraph_crypto::SignatureVerifier::verify(public_key, &message, &proof).unwrap_or(false) {
        Ok(())
    } else {
        Err(refuse("the proof does not verify under public_key"))
    }
}

/// Create a new agent
///
/// POST /agents
///
/// Creates a new agent with the given public key and optional display name.
///
/// Registering an agent is an IDENTITY act and provisions no login (backlog
/// 2f87eb08). It used to give every new agent an ACTIVE `agent` client with
/// `claims:write`, treating the caller's `agents:write` as the approval, so any
/// `agents:write` holder (a bulk ingester registering one agent per author)
/// minted a live login for every key it registered. Now a client is created
/// only when the request sets `login: true`, and it is ACTIVE only when the
/// caller also holds `claims:admin`; otherwise it is PENDING with no scope
/// granted, awaiting the same approval as a `/oauth/register` agent client.
#[cfg(feature = "db")]
pub async fn create_agent(
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    ViewerExtractor(viewer): ViewerExtractor,
    Json(request): Json<CreateAgentRequest>,
) -> Result<Json<AgentResponse>, ApiError> {
    // Enforce scope unconditionally: a request with no AuthContext is refused
    let Some(axum::Extension(ref auth)) = &auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".to_string(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["agents:write"])?;
    let login = request.login;

    let public_key = parse_public_key(&request.public_key)?;
    // Migration 148: the legacy public-constant key of a system role names a
    // system identity. Creating it would mint a second holder of that identity
    // (or, while the system agent still holds it, hand that agent back as a
    // find-hit and provision a client for it), so it is refused before any
    // insert and before any client provisioning.
    if epigraph_db::is_reserved_author_key(&public_key) {
        return Err(ApiError::ValidationError {
            field: "public_key".to_string(),
            reason: "this public key is a system agent's legacy public-constant key, \
                     derivable by anyone; it cannot be registered as an agent"
                .to_string(),
        });
    }

    let seed_derived = match request.key_kind.as_deref() {
        None | Some("ed25519") => false,
        Some(k) if k == epigraph_db::KEY_KIND_SEED_DERIVED => true,
        Some(other) => {
            return Err(ApiError::ValidationError {
                field: "key_kind".to_string(),
                reason: format!(
                    "unknown key_kind {other:?}: expected `ed25519` (the default) or \
                     `seed-derived`"
                ),
            });
        }
    };

    // A key computed from the name or ORCID this agent is registered under
    // proves nothing: anyone can compute it. Refused before any lookup, so the
    // answer is the same whether or not an agent holds the key.
    if !seed_derived
        && [
            request.display_name.clone(),
            request.display_name.as_ref().map(|n| format!("org:{n}")),
        ]
        .iter()
        .any(|name| {
            epigraph_db::repos::agent_lookup::derived_key_evidence(
                &public_key,
                name.as_deref(),
                request.orcid.as_deref(),
            ) != (false, false)
        })
    {
        return Err(ApiError::ValidationError {
            field: "public_key".to_string(),
            reason: "this public key is derived from the agent's own name or ORCID, so anyone can \
                     compute it; register the agent under a key of its own, or declare key_kind \
                     `seed-derived`"
                .to_string(),
        });
    }

    if seed_derived {
        check_key_kind_proof(
            &public_key,
            epigraph_db::KEY_KIND_SEED_DERIVED,
            request.key_kind_proof.as_deref(),
        )?;
    }

    // A login's client is stored under the display name, and the canonical
    // service-client names are `bootstrap_clients`' own.
    if login
        && request
            .display_name
            .as_deref()
            .is_some_and(epigraph_core::canonical_scopes::is_reserved_client_name)
    {
        return Err(ApiError::ValidationError {
            field: "display_name".to_string(),
            reason: "this name is reserved for a client the operator provisions; an agent with a \
                     login needs another name"
                .to_string(),
        });
    }

    let mut agent = Agent::new(public_key, request.display_name);
    if let Some(labels) = request.labels {
        agent.labels = labels;
    }
    if let Some(orcid) = request.orcid {
        agent.orcid = Some(orcid);
    }
    if let Some(ror_id) = request.ror_id {
        agent.ror_id = Some(ror_id);
    }
    // Note: properties stored via AgentRepository if column exists; currently
    // the Agent struct doesn't carry a properties field, so we rely on the
    // update path or direct DB write for properties. The field is accepted
    // here for forward-compatibility but not persisted until core model is extended.
    let _ = request.properties; // acknowledged but unused until core model supports it

    // The agent and its optional login client are one transaction stamped from
    // the caller's viewer.
    let mut tx = state.write_as(&viewer, "create_agent").await?;
    let (created_agent, was_created) =
        AgentRepository::create_or_get_declaring_conn(&mut tx, &agent, seed_derived).await?;
    let new_agent_id = Uuid::from(created_agent.id);

    // A login is provisioned only on an explicit request (backlog 2f87eb08),
    // and only for a *newly created* agent: on a find-hit the agent already
    // exists, and re-creating its client would hit the `oauth_clients` unique
    // constraint on `client_id`.
    //
    // Never for a `seed-derived` key: its private half is public, so an
    // active client for it is a credential anyone can use (backlog 57943a39).
    if was_created && login && !seed_derived {
        let client_id_str = hex::encode(public_key);
        let client_name = created_agent.display_name.as_deref().unwrap_or("Agent");
        let scopes: Vec<String> = AGENT_DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect();

        // `agents:write` is NOT the approval of a login: it is held by bulk
        // ingesters that register an agent per author, for identities that
        // never asked to log in. Only `claims:admin` approves one here; any
        // other caller gets a PENDING client with nothing granted, exactly
        // what `/oauth/register`'s agent arm writes, for an admin to approve.
        let admin = auth.has_scope(epigraph_core::canonical_scopes::CLAIMS_ADMIN);
        let (status, granted): (&str, Vec<String>) = if admin {
            ("active", scopes.clone())
        } else {
            ("pending", Vec::new())
        };

        // This path passes a REAL agent_id at creation time, so it is not
        // part of the "oauth_clients.agent_id is never populated" bug that
        // `AgentRepository::ensure_for_client` fixes for the other three
        // creation paths (`oauth/register.rs`, external provisioning,
        // `bootstrap_clients`). `ensure_for_client` is a no-op for a client
        // created here — it early-returns on the existing link.
        //
        // Do NOT "unify" the two: this one has a real Ed25519 agent whose
        // public_key IS a signature verifier (key_kind='ed25519'), whereas
        // ensure_for_client materialises a `derived` placeholder for a
        // keyless OAuth principal. Collapsing them would either lose the
        // real key or mark it derived.
        // In a SAVEPOINT: a refused client must not take the agent with it.
        let provisioned = async {
            use sqlx::Acquire as _;
            let mut sp = (*tx).begin().await?;
            OAuthClientRepository::create_conn(
                &mut sp,
                &client_id_str,
                None, // no client_secret_hash for agent clients
                client_name,
                "agent",
                &scopes,  // allowed_scopes: what an approval may grant
                &granted, // granted_scopes: all of them for an admin, else none
                status,
                Some(new_agent_id),   // agent_id
                Some(auth.client_id), // owner_id = the creating user/service
                None,                 // legal_entity_name
                None,                 // legal_contact_email
                None, // redirect_uris: agents use Ed25519 assertion auth, no redirect
            )
            .await?;
            sp.commit().await?;
            Ok::<(), epigraph_db::DbError>(())
        }
        .await;
        if let Err(e) = provisioned {
            // Log but don't fail agent creation
            tracing::warn!(
                agent_id = %new_agent_id,
                error = %e,
                "Failed to provision the requested OAuth client for new agent"
            );
        }
    }

    tx.commit().await?;

    // On a find-hit the response is an EXISTING agent's row, and `orcid` /
    // `ror_id` are its profile DETAILS (backlog 761c2b05): posting someone
    // else's public key (which `GET /api/v1/agents` serves) must not read back
    // a private profile's ORCID. This handler has no viewer, so it applies
    // the strict arms of the profile rule only: the agent itself or
    // `claims:admin` sees them; everyone else gets null, even for a public
    // profile, whose detail `GET /api/v1/agents/:id` still serves. A newly
    // created row echoes what this caller just supplied.
    //
    // The NAME of an existing human principal is gated the same way the agent
    // routes gate it (migration 309's disclosure, on a connection stamped from
    // the caller's viewer): a find-hit must not read back a name
    // `GET /api/v1/agents/:id` would null.
    let mut created_agent = created_agent;
    if !was_created {
        let mut read = scoped_read(&state, &viewer, "create_agent").await?;
        let d = AgentDisclosureRepository::disclosure(&mut read, &[new_agent_id])
            .await?
            .remove(&new_agent_id)
            .unwrap_or_default();
        if !d.named {
            // Shown as a nameless service principal is (operator ruling C7).
            created_agent.display_name = d.unnamed_as;
        }
    }
    let mut response: AgentResponse = created_agent.into();
    if !was_created
        && auth.agent_id != Some(new_agent_id)
        && !auth.has_scope(epigraph_core::canonical_scopes::CLAIMS_ADMIN)
    {
        response.orcid = None;
        response.ror_id = None;
    }

    Ok(Json(response))
}

/// Create a new agent (placeholder - no database)
///
/// POST /agents
///
/// Returns a placeholder response when DB is not enabled.
#[cfg(not(feature = "db"))]
pub async fn create_agent(
    State(_state): State<AppState>,
    Json(request): Json<CreateAgentRequest>,
) -> Result<Json<AgentResponse>, ApiError> {
    let public_key = parse_public_key(&request.public_key)?;

    let response = AgentResponse {
        id: Uuid::new_v4(),
        display_name: request.display_name,
        public_key: hex::encode(public_key),
        created_at: chrono::Utc::now(),
        labels: vec![],
        orcid: None,
        ror_id: None,
        linked_identities: Vec::new(),
    };

    Ok(Json(response))
}

/// Get an agent by ID
///
/// GET /agents/:id
///
/// Returns agent information including their public key. `display_name` is,
/// for a human principal the caller may not see named, the `oauth:<client
/// row id>` placeholder a nameless service principal carries (operator
/// ruling C7), and `orcid` /
/// `ror_id` are profile DETAILS, null unless the caller may see the agent's
/// profile: both decided by migration 309's `epigraph_agent_disclosure` on the
/// caller's stamped connection (`epigraph_db::AgentDisclosureRepository`, the
/// rule `get_public_profile` and `find_agent` apply). An unnamed human
/// answers 200 like any agent; its id is never withheld. An author record that
/// was merged into another (migration 476) answers with the other one, to a
/// caller who may read both.
#[cfg(feature = "db")]
pub async fn get_agent(
    State(state): State<AppState>,
    ViewerExtractor(viewer): ViewerExtractor,
    Path(id): Path<Uuid>,
) -> Result<Json<AgentResponse>, ApiError> {
    let mut read = scoped_read(&state, &viewer, "get_agent").await?;
    // A merged author record answers as the one it was merged into.
    let id = AgentRepository::merged_into(&mut *read, id)
        .await?
        .unwrap_or(id);
    let agent_id = AgentId::from_uuid(id);

    // `agents` is `USING (true)` (migration 077 section 9): the stamp narrows
    // no row here; it is what the profile-visibility read below needs.
    let agent = AgentRepository::get_by_id(&mut *read, agent_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Agent".to_string(),
            id: id.to_string(),
        })?;
    let d = AgentDisclosureRepository::disclosure(&mut read, &[id]).await?;
    // Migration 371's links, on the same stamped connection: empty unless the
    // agent is a human named to this caller with a live link.
    let linked = epigraph_db::AgentLookupRepository::linked_identities(&mut read, id).await?;

    let mut response = redact_profile(agent, &d);
    response.linked_identities = linked
        .into_iter()
        .map(|l| LinkedIdentityResponse {
            agent_id: l.agent_id,
            display_name: l.display_name,
            link_id: l.link_id,
        })
        .collect();
    Ok(Json(response))
}

/// A viewer-stamped connection for `handler`, or the 500 every scoped read in
/// this file (and the activity and conflict reads) answers when
/// none can be had.
#[cfg(feature = "db")]
pub(crate) async fn scoped_read<'s>(
    state: &'s AppState,
    viewer: &epigraph_db::Viewer,
    handler: &'static str,
) -> Result<epigraph_db::ScopedRead<'s>, ApiError> {
    state.read_as(viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler,
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })
}

/// The agent as the caller may see it: `display_name` replaced by the
/// placeholder a nameless service principal carries when not `named`
/// (operator ruling C7), `orcid` / `ror_id` nulled when not `details`. An id
/// missing from `d` (never true for a row just read) is treated as fully
/// hidden: the fail direction is closed.
#[cfg(feature = "db")]
fn redact_profile(
    mut agent: Agent,
    d: &std::collections::HashMap<Uuid, epigraph_db::Disclosure>,
) -> AgentResponse {
    let disclosure = d.get(&Uuid::from(agent.id)).cloned().unwrap_or_default();
    epigraph_db::redact_agent(&mut agent, disclosure);
    agent.into()
}

/// Get an agent by ID (placeholder - no database)
///
/// GET /agents/:id
///
/// Returns placeholder data until DB integration is complete.
#[cfg(not(feature = "db"))]
pub async fn get_agent(
    State(_state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AgentResponse>, ApiError> {
    let response = AgentResponse {
        id,
        display_name: Some("Placeholder Agent".to_string()),
        public_key: "0".repeat(64), // Placeholder hex-encoded key
        created_at: chrono::Utc::now(),
        labels: vec![],
        orcid: None,
        ror_id: None,
        linked_identities: Vec::new(),
    };

    Ok(Json(response))
}

/// List agents with pagination and optional label / public-key filters
///
/// GET /agents?limit=20&offset=0&label=person
/// GET /api/v1/agents?public_key=<64 hex>
///
/// Returns a paginated list of agents ordered by creation date (newest first).
/// When `label` is provided, only agents with that PROV-O label are returned.
/// `orcid` and `ror_id` are null for every agent whose profile the caller may
/// not see, as in [`get_agent`].
///
/// When `public_key` is provided, the answer is the one agent holding that
/// exact key (`total` 0 or 1), still filtered by `label` if that is given, so
/// a caller resolves an agent by key in ONE request instead of paging the
/// whole list. That lookup reads on the caller's viewer-stamped connection
/// ([`AppState::read_as`]), as every arm does: `agents_identity` (migration
/// 405) shows every public agent and a group author node to its group's
/// members only, so the row is the one the caller's own list would page to:
/// the filter exposes nothing the list does not, and its `orcid` / `ror_id`
/// are nulled by the same profile-visibility rule (backlog 761c2b05).
///
/// The handler takes a [`ViewerExtractor`], so a token that names no
/// principal is refused 401 on every arm, as `search_agents` and
/// `get_agent_reputation` in this file already refuse it.
///
/// [`AppState::read_as`]: crate::AppState::read_as
#[cfg(feature = "db")]
pub async fn list_agents(
    State(state): State<AppState>,
    ViewerExtractor(viewer): ViewerExtractor,
    Query(params): Query<AgentListParams>,
) -> Result<Json<PaginatedResponse<AgentResponse>>, ApiError> {
    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);

    if let Some(ref hex_key) = params.public_key {
        let key = parse_public_key(hex_key.trim())?;
        let mut read = state.read_as(&viewer).await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "list_agents",
                "could not acquire a viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to acquire a scoped connection".to_string(),
            }
        })?;
        let found = AgentRepository::get_by_public_key(&mut *read, &key)
            .await?
            .filter(|a| match params.label.as_ref() {
                None => true,
                Some(label) => a.labels.contains(label),
            });
        let total = i64::from(found.is_some());
        // The same profile redaction as the list arms below (backlog
        // 761c2b05): a key lookup must not disclose an ORCID / ROR id the
        // list would null.
        let ids: Vec<Uuid> = found.iter().map(|a| Uuid::from(a.id)).collect();
        let d = AgentDisclosureRepository::disclosure(&mut read, &ids).await?;
        // One match at most, so `offset` past it pages to nothing.
        let items: Vec<AgentResponse> = found
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .map(|a| redact_profile(a, &d))
            .collect();
        return Ok(Json(PaginatedResponse {
            items,
            total,
            limit,
            offset,
        }));
    }

    // The rows, the count and the profile-visibility read all come from the
    // caller's stamped connection: since migration 405 `agents_identity`
    // shows a group author node to its group's members only, so the raw pool
    // (no principal) would hide a member's own nodes and the stamp is what
    // decides. The redaction is applied after both branches, so a label
    // filter cannot skip it.
    let mut read = scoped_read(&state, &viewer, "list_agents").await?;
    let (agents, total) = if let Some(ref label) = params.label {
        let agents = AgentRepository::list_by_label(&mut *read, label, limit, offset).await?;
        let total = AgentRepository::count_by_label(&mut *read, label).await?;
        (agents, total)
    } else {
        let agents = AgentRepository::list(&mut *read, limit, offset).await?;
        let total = AgentRepository::count(&mut *read).await?;
        (agents, total)
    };
    let ids: Vec<Uuid> = agents.iter().map(|a| Uuid::from(a.id)).collect();
    let d = AgentDisclosureRepository::disclosure(&mut read, &ids).await?;
    let items: Vec<AgentResponse> = agents.into_iter().map(|a| redact_profile(a, &d)).collect();

    Ok(Json(PaginatedResponse {
        items,
        total,
        limit,
        offset,
    }))
}

/// List agents with pagination (placeholder - no database)
///
/// GET /agents?limit=20&offset=0
///
/// Returns an empty list when DB is not enabled.
#[cfg(not(feature = "db"))]
pub async fn list_agents(
    State(_state): State<AppState>,
    Query(params): Query<AgentListParams>,
) -> Result<Json<PaginatedResponse<AgentResponse>>, ApiError> {
    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);

    Ok(Json(PaginatedResponse {
        items: vec![],
        total: 0,
        limit,
        offset,
    }))
}

/// Query parameters of `GET /api/v1/agents/search`.
#[derive(Deserialize, Debug)]
pub struct AgentSearchParams {
    /// The name, or the ORCID / ROR id on the agent's own record, to look up.
    /// Required.
    pub name: String,
    /// Keep only agents of this kind: `human`, `llm_agent`, `system`, `role`,
    /// `ingest_author` or `unknown`.
    pub kind: Option<String>,
    /// Keep only agents holding this role (`role:<key>` or `<key>`).
    pub role: Option<String>,
    /// At most this many results (default 10, at most 25).
    pub limit: Option<i64>,
}

/// The scope `GET /api/v1/agents/search` requires: the card counts claims
/// and names agents, both claim-reading facts (the MCP `find_agent` /
/// `get_agent` tools are mapped to the same scope).
#[cfg(feature = "db")]
pub const AGENT_SEARCH_SCOPE: &str = "claims:read";

/// Find agents by name
///
/// GET /api/v1/agents/search?name=&kind=&role=&limit=
///
/// Case-insensitive, accent-folded name match (plus the exact ORCID / ROR id
/// on the agent's own record, where the caller may see it; never the ORCID a
/// document gives for an author), ranked exact > prefix > similar, each result
/// carrying the card that tells near-duplicates apart: kind (derived from
/// evidence the caller may see), the roles it may see, the human the agent
/// is currently bound to (shown to every reader; none once its link is
/// retired), created_at, and counts of authored papers (not awaiting
/// countersignature, and pending apart) and asserted claims computed under
/// the caller's viewer.
/// The same code and viewer rules serve MCP `find_agent`
/// (`epigraph_db::AgentLookupRepository::find`). Requires authentication.
#[cfg(feature = "db")]
pub async fn search_agents(
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    ViewerExtractor(viewer): ViewerExtractor,
    Query(params): Query<AgentSearchParams>,
) -> Result<Json<epigraph_db::FindAgentResult>, ApiError> {
    // Fail closed: no AuthContext is a 401, never a skipped scope check.
    let Some(axum::Extension(auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "agent search requires authentication".into(),
        });
    };
    crate::middleware::scopes::check_scopes(&auth, &[AGENT_SEARCH_SCOPE])?;
    let query = epigraph_db::FindAgentQuery::new(
        &params.name,
        params.kind.as_deref(),
        params.role.as_deref(),
        params.limit,
    )
    .map_err(|e| match e {
        epigraph_db::DbError::InvalidData { reason } => ApiError::ValidationError {
            field: "name/kind/role".to_string(),
            reason,
        },
        other => other.into(),
    })?;
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "search_agents",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;
    let result = epigraph_db::AgentLookupRepository::find(&mut read, &viewer, &query).await?;
    Ok(Json(result))
}

/// `GET /api/v1/agents/me`: the agent the bearer token acts as. Exactly these
/// two fields.
#[cfg(feature = "db")]
#[derive(Serialize, Debug)]
pub struct WhoAmIResponse {
    pub agent_id: Uuid,
    pub display_name: Option<String>,
}

/// The scope `GET /api/v1/agents/me` requires.
#[cfg(feature = "db")]
pub const WHOAMI_SCOPE: &str = "claims:read";

/// Who am I
///
/// GET /api/v1/agents/me
///
/// The agent id of the request's verified principal (the token's agent,
/// never anything the request names) and that agent's display name. A client
/// that acts for an agent checks with it that its token writes as the agent
/// it was told to act as (`decompose_claims --as-agent`, backlog 076e94cc).
/// 401 without a token, 403 without `claims:read`.
#[cfg(feature = "db")]
pub async fn get_me(
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    ViewerExtractor(viewer): ViewerExtractor,
) -> Result<Json<WhoAmIResponse>, ApiError> {
    // Fail closed: no AuthContext is a 401, never a skipped scope check.
    let Some(axum::Extension(auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "GET /api/v1/agents/me requires authentication".into(),
        });
    };
    crate::middleware::scopes::check_scopes(&auth, &[WHOAMI_SCOPE])?;
    let agent_id = viewer.principal().ok_or_else(|| ApiError::Unauthorized {
        reason: "GET /api/v1/agents/me needs a token that acts as an agent".into(),
    })?;
    let mut read = scoped_read(&state, &viewer, "get_me").await?;
    let display_name = AgentRepository::get_by_id(&mut *read, AgentId::from_uuid(agent_id))
        .await?
        .and_then(|a| a.display_name);
    Ok(Json(WhoAmIResponse {
        agent_id,
        display_name,
    }))
}

/// Query parameters of `GET /api/v1/agents/author-naming`: exactly one of
/// `agent_id` and `public_key` names the author.
#[cfg(feature = "db")]
#[derive(Deserialize, Debug)]
pub struct AuthorNamingParams {
    pub agent_id: Option<Uuid>,
    /// Ed25519 public key (64 hex characters). It need not be registered.
    pub public_key: Option<String>,
    /// A packet's `claim.idempotency_key`, to learn whether the caller has
    /// already stored that packet.
    pub idempotency_key: Option<String>,
    /// Full git commit hashes, separated by commas (at most
    /// [`MAX_COMMIT_HASHES`]), to learn which claims name them.
    pub commit_hashes: Option<String>,
    /// Whether the packet carries `claim.labels`, which need a scope of their
    /// own.
    pub labels: Option<bool>,
}

/// How many commits one `GET /api/v1/agents/author-naming` may ask about.
#[cfg(feature = "db")]
pub const MAX_COMMIT_HASHES: usize = 100;

/// The hashes of `commit_hashes`, in the lower case git prints them in.
#[cfg(feature = "db")]
fn parse_commit_hashes(list: &str) -> Result<Vec<String>, ApiError> {
    let hashes: Vec<String> = list
        .split(',')
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let is_hash =
        |h: &String| matches!(h.len(), 40 | 64) && h.bytes().all(|b| b.is_ascii_hexdigit());
    if hashes.len() > MAX_COMMIT_HASHES || !hashes.iter().all(is_hash) {
        return Err(ApiError::ValidationError {
            field: "commit_hashes".to_string(),
            reason: format!(
                "give 1 to {MAX_COMMIT_HASHES} full commit hashes (40 or 64 hex characters), \
                 separated by commas"
            ),
        });
    }
    Ok(hashes)
}

/// `GET /api/v1/agents/author-naming`: whether the caller may name the author.
#[cfg(feature = "db")]
#[derive(Serialize, Debug)]
pub struct AuthorNamingResponse {
    /// The registered agent, `null` when none the caller may see matches.
    pub agent_id: Option<Uuid>,
    /// `admitted`, or why a submit in this author's name is refused:
    /// - `no_such_agent`: no agent has the given `agent_id`;
    /// - `unbound`: the caller or the author has no live human (`OPL01`);
    /// - `retired`: the author's link to the caller's own human was retired,
    ///   which is permanent;
    /// - `other_human`: the author belongs to another human (`OPL02`);
    /// - `author_revoked`: the author's membership of its own group is revoked;
    /// - `not_writable`: the claim would go to a group the caller does not
    ///   write;
    /// - `no_role_holder`: a role involved has no live holder (`ROL01`).
    pub verdict: &'static str,
    /// Whether the caller itself is bound to a human operator. When it is not,
    /// `unbound` is about the caller, whatever the author.
    pub caller_bound: bool,
    /// Whether the caller has stored a packet under the given
    /// `idempotency_key`. A repeat of that packet is answered from its record,
    /// whatever the verdict.
    pub stored: bool,
    /// The claims that name each commit of `commit_hashes`, in the groups the
    /// caller writes; a commit that none names is left out. Naming a commit
    /// does not make a claim the commit's own, see
    /// [`ClaimRepository::claims_naming_commits`].
    pub commit_claims:
        std::collections::BTreeMap<String, Vec<epigraph_db::repos::claim::CommitNamingClaim>>,
}

/// May the caller name this agent as a packet's author
///
/// GET /api/v1/agents/author-naming?public_key=<64 hex>
/// GET /api/v1/agents/author-naming?agent_id=<uuid>
///
/// The author and owner-group checks of `POST /api/v1/submit/packet` for a
/// packet that names no visibility, asked without a packet, so a client that
/// writes as several agents (`ingest_git`) can check all of them before its
/// first write (backlog 95e46610). A public key no agent holds is answered as
/// the agent it would be registered as: bound to no human, and writing to a
/// group of its own.
///
/// Nothing is written. The owner group is resolved by the submit's own code,
/// which can provision the author's personal group, so all of it runs on one
/// transaction that is always rolled back.
///
/// With `commit_hashes` it also lists the claims that name those commits, so
/// that client can stop before it stores a second one when the author or the
/// caller of the first run was another.
///
/// It answers for the author alone. A submit also checks the packet itself:
/// its signature, where the server requires one, and its content. Of the packet
/// it is told only, with `labels=true`, that it carries labels; it takes it to
/// have evidence, so where agent scopes are enforced it can refuse a caller
/// whose packet has none.
///
/// Same scope as the submit it stands for (`claims:write`).
#[cfg(feature = "db")]
pub async fn author_naming(
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<AuthorNamingParams>,
) -> Result<Json<AuthorNamingResponse>, ApiError> {
    let caller = viewer.principal().ok_or_else(|| ApiError::Unauthorized {
        reason: "GET /api/v1/agents/author-naming needs a token that acts as an agent".into(),
    })?;
    // Stamped as the submit's own transaction is, so the operator-binding
    // valve and the writable groups are the ones that write would meet. Never
    // committed: dropping it rolls back.
    let mut tx = state.begin_claim_write(&viewer, "author_naming").await?;
    let found = match (params.agent_id, params.public_key.as_deref()) {
        (Some(id), None) => AgentRepository::get_by_id(&mut *tx, AgentId::from_uuid(id)).await?,
        (None, Some(key)) => {
            let key = parse_public_key(key.trim())?;
            AgentRepository::get_by_public_key(&mut *tx, &key).await?
        }
        _ => {
            return Err(ApiError::ValidationError {
                field: "agent_id/public_key".to_string(),
                reason: "give exactly one of agent_id and public_key".to_string(),
            })
        }
    };
    let agent_id = found.map(|a| Uuid::from(a.id));
    let caller_bound = AgentRepository::author_binding(&mut tx, caller)
        .await?
        .is_some();
    let stored = match params.idempotency_key.as_deref() {
        Some(key) => epigraph_db::repos::submit_idempotency::SubmitIdempotencyRepository::find(
            &mut tx, caller, key,
        )
        .await?
        .is_some(),
        None => false,
    };
    let commit_claims = match params.commit_hashes.as_deref() {
        Some(list) => {
            let hashes = parse_commit_hashes(list)?;
            ClaimRepository::claims_naming_commits(&mut tx, &viewer, &hashes).await?
        }
        None => std::collections::BTreeMap::new(),
    };
    let verdict = if agent_id.is_none() && params.agent_id.is_some() {
        "no_such_agent"
    } else {
        author_verdict(
            &mut tx,
            &viewer,
            caller,
            agent_id,
            params.labels.unwrap_or(false),
        )
        .await?
    };
    drop(tx);
    Ok(Json(AuthorNamingResponse {
        agent_id,
        verdict,
        caller_bound,
        stored,
        commit_claims,
    }))
}

/// The verdict of [`author_naming`] for a registered author, or (`None`) for
/// one that would be registered first. The checks run in the submit's order.
/// `conn` must be a transaction the caller rolls back; a refusal may leave it
/// aborted.
#[cfg(feature = "db")]
async fn author_verdict(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    caller: Uuid,
    author: Option<Uuid>,
    labels: bool,
) -> Result<&'static str, ApiError> {
    // The nil id is no agent's, so it has no binding, as a new agent has none.
    let id = author.unwrap_or_else(Uuid::nil);
    // Only a link to the caller's OWN human is reported as retired.
    let retired = AgentRepository::human_of(conn, id, true).await?.is_none()
        && match AgentRepository::human_of(conn, id, false).await? {
            Some(human) => AgentRepository::human_of(conn, caller, true).await? == Some(human),
            None => false,
        };
    let verdict = match AgentRepository::author_naming(conn, Some(caller), id).await? {
        epigraph_db::AuthorNaming::Unbound => "unbound",
        epigraph_db::AuthorNaming::OtherHuman => "other_human",
        epigraph_db::AuthorNaming::Admitted => match author {
            Some(author) => match default_write(conn, viewer, caller, author, labels).await {
                Ok(true) => "admitted",
                Ok(false) => "not_writable",
                Err(epigraph_db::DbError::OperatorLinkRequired { .. }) => "unbound",
                Err(epigraph_db::DbError::OperatorScopeRefused { .. }) => "not_writable",
                Err(epigraph_db::DbError::RoleHolderRequired { .. }) => "no_role_holder",
                Err(e) if e.is_agent_scope_refusal() => "not_writable",
                Err(e) if e.is_personal_group_refusal() => "author_revoked",
                Err(e) => return Err(e.into()),
            },
            // A newly registered agent writes no team, so its claim goes to a
            // personal group that only it writes.
            None if epigraph_db::ClaimRepository::session_may_own_in(conn, None).await? => {
                "admitted"
            }
            None => "not_writable",
        },
    };
    Ok(match verdict {
        "unbound" | "not_writable" if retired => "retired",
        other => other,
    })
}

/// Whether `caller` writes the group that a claim by `author` naming no
/// visibility goes to: the submit's resolution, its stamp, then the claims
/// trigger's checks of the writer and the agent scopes its rows need.
#[cfg(feature = "db")]
async fn default_write(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    caller: Uuid,
    author: Uuid,
    labels: bool,
) -> Result<bool, epigraph_db::DbError> {
    let resolved = epigraph_db::ClaimRepository::resolve_write_decl(
        conn,
        author,
        epigraph_core::VisibilityChoice::Default,
    )
    .await?;
    let group = resolved
        .decl
        .owner_group_bind()
        .unwrap_or(resolved.home_group);
    // An author writing as itself is also stamped with its own home group and
    // with the team it writes through its human. For a team the submit asks the
    // viewer, for a personal group row security decides.
    let writes = if resolved.resolved == "team" {
        (caller == author && resolved.operator_grant.is_some())
            || viewer.writable_groups().contains(&group)
    } else {
        caller == author
            || epigraph_db::ClaimRepository::session_may_own_in(conn, Some(group)).await?
    };
    if !writes {
        return Ok(false);
    }
    AgentRepository::require_writer_authority(conn, author, Some(caller), group).await?;
    AgentRepository::require_submit_scopes(conn, group, labels).await?;
    Ok(true)
}

/// Get an agent's reputation score
///
/// GET /agents/:id/reputation
///
/// Computes a reputation score from the agent's claim history.
/// Reputation is derived FROM claim outcomes, never used AS INPUT to truth calculation.
/// This prevents the "Appeal to Authority" fallacy.
#[cfg(feature = "db")]
pub async fn get_agent_reputation(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AgentReputationResponse>, ApiError> {
    let agent_id = AgentId::from_uuid(id);

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_agent_reputation",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // 1. Look up the agent (404 if not found).
    //
    // Stamping this statement narrows NOTHING and is not claimed to: migration
    // 077 section 9 gives `agents` the policy `agents_identity FOR SELECT TO
    // PUBLIC USING (true)`. It shares the connection so that the reputation this
    // handler returns is computed under ONE tenancy stamp rather than two
    // checkouts'. That is the property the shared connection delivers; it is NOT
    // a shared snapshot, because a `ScopedRead` is a bare connection under
    // `SessionGucMode::Session` and READ COMMITTED under `Transaction`.
    let agent = AgentRepository::get_by_id(&mut *read, agent_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Agent".to_string(),
            id: id.to_string(),
        })?;

    // 2. Fetch all claims by this agent. THIS is the read the stamp bears on:
    // `claims` is FORCEd and `get_by_agent` splices the viewer.
    let claims = ClaimRepository::get_by_agent(&mut *read, &viewer, agent_id).await?;

    // The name as the caller may see it (migration 309, on this stamped
    // connection): an unnamed human's reputation reads as a nameless service
    // principal's (its `oauth:<client row id>` placeholder, ruling C7).
    let mut agent = agent;
    let d = AgentDisclosureRepository::disclosure(&mut read, &[id]).await?;
    epigraph_db::redact_agent(&mut agent, d.get(&id).cloned().unwrap_or_default());

    // 3. Convert claims into ClaimOutcome structs
    let now = chrono::Utc::now();
    let outcomes: Vec<ClaimOutcome> = claims
        .iter()
        .map(|claim| {
            let age = now.signed_duration_since(claim.created_at);
            #[allow(clippy::cast_precision_loss)]
            let age_days = (age.num_hours() as f64 / 24.0).max(0.0);
            ClaimOutcome {
                truth_value: claim.truth_value.value(),
                age_days,
                was_refuted: claim.truth_value.value() < REFUTATION_THRESHOLD,
            }
        })
        .collect();

    // 4. Calculate reputation score
    let calculator = ReputationCalculator::new();
    let reputation_score =
        calculator
            .calculate(&outcomes)
            .map_err(|e| ApiError::InternalError {
                message: format!("Reputation calculation failed: {}", e),
            })?;

    // 5. Compute response statistics
    let total_claims = claims.len();
    let verified_claims = claims
        .iter()
        .filter(|c| c.truth_value.is_verified_true())
        .count();
    let claim_age_days_avg = if outcomes.is_empty() {
        0.0
    } else {
        outcomes.iter().map(|o| o.age_days).sum::<f64>() / outcomes.len() as f64
    };

    Ok(Json(AgentReputationResponse {
        agent_id: id,
        display_name: agent.display_name,
        reputation_score,
        total_claims,
        verified_claims,
        claim_age_days_avg,
    }))
}

/// Get an agent's reputation score (placeholder - no database)
///
/// GET /agents/:id/reputation
///
/// Returns a placeholder response with initial reputation when DB is not enabled.
#[cfg(not(feature = "db"))]
pub async fn get_agent_reputation(
    State(_state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AgentReputationResponse>, ApiError> {
    let calculator = ReputationCalculator::new();
    let reputation_score = calculator
        .calculate(&[])
        .map_err(|e| ApiError::InternalError {
            message: format!("Reputation calculation failed: {}", e),
        })?;

    Ok(Json(AgentReputationResponse {
        agent_id: id,
        display_name: Some("Placeholder Agent".to_string()),
        reputation_score,
        total_claims: 0,
        verified_claims: 0,
        claim_age_days_avg: 0.0,
    }))
}

// =============================================================================
// AGENT CLAIMS (via ATTRIBUTED_TO edges)
// =============================================================================

/// Query parameters for the agent claims endpoint
#[derive(Deserialize, Debug)]
pub struct AgentClaimsParams {
    /// Maximum number of items to return (default: 20, max: 100)
    #[serde(default = "default_agent_claims_limit")]
    pub limit: i64,
    /// Number of items to skip (default: 0)
    #[serde(default)]
    pub offset: i64,
    /// Minimum truth value filter (default: 0.0)
    #[serde(default)]
    pub min_truth: f64,
}

fn default_agent_claims_limit() -> i64 {
    20
}

/// Response for agent claims endpoint, includes attribution metadata
#[derive(Serialize, Debug)]
pub struct AttributedClaimResponse {
    #[serde(flatten)]
    pub claim: ClaimResponse,
    /// PROV-O edge properties (role, position, contributions)
    pub attribution: serde_json::Value,
}

/// List claims attributed to an agent via ATTRIBUTED_TO edges
///
/// GET /api/v1/agents/:id/claims?limit=50&offset=0&min_truth=0.0
///
/// Traverses `prov:wasAttributedTo` edges to return all claims attributed to
/// the given agent. Works for both human author agents and digital ingestion agents.
///
/// Returns claims linked via ATTRIBUTED_TO edges (claim → agent), with pagination
/// and optional minimum truth value filtering.
#[cfg(feature = "db")]
pub async fn agent_claims(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(params): Query<AgentClaimsParams>,
) -> Result<Json<PaginatedResponse<AttributedClaimResponse>>, ApiError> {
    let agent_id = AgentId::from_uuid(id);
    // A filter outside [0.0, 1.0] is a 400, not clamped, before anything is read.
    let min_truth = epigraph_core::validate_unit_interval("min_truth", params.min_truth)?;

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "agent_claims",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Verify agent exists. As in `get_agent_reputation`, `agents_identity`
    // does not narrow, so this site shares the connection for coherence with
    // the two `edges`/`claims` reads below rather than for suppression.
    AgentRepository::get_by_id(&mut *read, agent_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Agent".to_string(),
            id: id.to_string(),
        })?;

    // Clamp pagination
    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);

    // Query claims via ATTRIBUTED_TO edges.
    //
    // The page and its total now come off the SAME connection, which is what
    // makes `total` describe the set `rows` was drawn from. On two checkouts
    // they could disagree — and a total larger than the viewer's visible set is
    // itself a cardinality disclosure.
    let rows =
        EdgeRepository::get_claims_attributed_to(&mut *read, &viewer, id, min_truth, limit, offset)
            .await?;

    let total =
        EdgeRepository::count_claims_attributed_to(&mut *read, &viewer, id, min_truth).await?;

    // The page's labels, in one read on the same viewer-stamped connection
    // (backlog a8b785a7: every item used to carry `labels: []`). A failed read
    // is an error, not an empty label list: `[]` would claim the claims are
    // unlabelled. The page has one row per attribution EDGE, so a claim with
    // two edges to this agent appears twice; each row reads the map without
    // consuming it, so both copies carry the labels.
    let ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let labels = ClaimRepository::labels_by_ids(&mut *read, &viewer, &ids)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("agent_claims: failed to read the claims' labels: {e}"),
        })?;

    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, &viewer, &ids, &[])
            .await?;

    let items: Vec<AttributedClaimResponse> = rows
        .into_iter()
        .map(|row| {
            let claim = ClaimResponse {
                id: row.id,
                content: row.content,
                truth_value: row.truth_value,
                agent_id: row.agent_id,
                trace_id: row.trace_id,
                created_at: row.created_at,
                updated_at: row.updated_at,
                privacy_tier: None,
                encrypted_content: None,
                encryption_epoch: None,
                group_id: None,
                labels: labels.get(&row.id).cloned().unwrap_or_default(),
                was_created: false,
                authored_by: None,
                retirement: None,
                candidate_state: uncommitted.state_of(row.id),
                visibility: None,
                owner_group_id: None,
                visibility_note: None,
            };
            AttributedClaimResponse {
                claim,
                attribution: row.edge_properties,
            }
        })
        .collect();

    Ok(Json(PaginatedResponse {
        items,
        total,
        limit,
        offset,
    }))
}

/// List claims attributed to an agent (placeholder - no database)
///
/// GET /api/v1/agents/:id/claims
#[cfg(not(feature = "db"))]
pub async fn agent_claims(
    State(_state): State<AppState>,
    Path(_id): Path<Uuid>,
    Query(params): Query<AgentClaimsParams>,
) -> Result<Json<PaginatedResponse<AttributedClaimResponse>>, ApiError> {
    // The same refusal as the database build, so both answer one contract.
    epigraph_core::validate_unit_interval("min_truth", params.min_truth)?;
    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);

    Ok(Json(PaginatedResponse {
        items: vec![],
        total: 0,
        limit,
        offset,
    }))
}

// =============================================================================
// EPISTEMIC PROFILE
// =============================================================================
//
// `GET /api/v1/agents/:id/epistemic-profile` (the Explorer's agent page reads
// it). The handler serves every statement on ONE viewer-stamped connection from
// [`AppState::read_as`]: the agent row, its name through migration 309's
// disclosure, and the two viewer-spliced `AgentProfileRepository` reads.

/// An agent's epistemic profile: what its attributed claims look like in aggregate.
#[derive(Debug, Serialize)]
pub struct EpistemicProfileResponse {
    pub agent_id: Uuid,
    pub display_name: Option<String>,
    pub claim_count: usize,
    pub evidence_distribution: HashMap<String, f64>,
    pub epistemic_status_distribution: HashMap<String, f64>,
    pub mean_truth_value: f64,
    pub refutation_rate: f64,
    pub topics: Vec<String>,
    pub time_range: Option<TimeRange>,
}

#[derive(Debug, Serialize)]
pub struct TimeRange {
    pub first: chrono::DateTime<chrono::Utc>,
    pub last: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct EpistemicProfileParams {
    // Future: topic filter, date range
}

/// GET /api/v1/agents/:id/epistemic-profile
///
/// Aggregates an agent's claim history into an epistemic profile showing
/// evidence type distribution, truth value statistics, and refutation rate.
#[cfg(feature = "db")]
pub async fn epistemic_profile(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(_params): Query<EpistemicProfileParams>,
) -> Result<Json<EpistemicProfileResponse>, ApiError> {
    let agent_id = AgentId::from_uuid(id);
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "epistemic_profile",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Verify agent exists
    let mut agent = AgentRepository::get_by_id(&mut *read, agent_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Agent".to_string(),
            id: id.to_string(),
        })?;
    // The name as the caller may see it (migration 309, on this stamped
    // connection; spec 7 row F1).
    let d = epigraph_db::AgentDisclosureRepository::disclosure(&mut read, &[id]).await?;
    epigraph_db::redact_agent(&mut agent, d.get(&id).cloned().unwrap_or_default());

    // Fetch claims
    let claims = AgentProfileRepository::get_agent_profile_claims(&mut *read, &viewer, id).await?;
    let claim_count = claims.len();

    if claim_count == 0 {
        return Ok(Json(EpistemicProfileResponse {
            agent_id: id,
            display_name: agent.display_name,
            claim_count: 0,
            evidence_distribution: HashMap::new(),
            epistemic_status_distribution: HashMap::new(),
            mean_truth_value: 0.0,
            refutation_rate: 0.0,
            topics: vec![],
            time_range: None,
        }));
    }

    // Compute truth value stats
    let sum_truth: f64 = claims.iter().map(|c| c.truth_value).sum();
    let mean_truth = sum_truth / claim_count as f64;

    // Refutation rate (truth < 0.2)
    let refuted = claims.iter().filter(|c| c.truth_value < 0.2).count();
    let refutation_rate = refuted as f64 / claim_count as f64;

    // Epistemic status distribution
    let mut status_dist: HashMap<String, usize> = HashMap::new();
    for claim in &claims {
        let status = if claim.truth_value < 0.2 {
            "refuted"
        } else if claim.truth_value < 0.4 {
            "contested"
        } else if claim.truth_value >= 0.8 {
            "verified"
        } else {
            "active"
        };
        *status_dist.entry(status.to_string()).or_insert(0) += 1;
    }
    let status_distribution: HashMap<String, f64> = status_dist
        .into_iter()
        .map(|(k, v)| (k, v as f64 / claim_count as f64))
        .collect();

    // Evidence distribution
    let ev_rows =
        AgentProfileRepository::get_agent_evidence_distribution(&mut *read, &viewer, id).await?;
    let ev_total: i64 = ev_rows.iter().map(|r| r.count).sum();
    let evidence_distribution: HashMap<String, f64> = if ev_total > 0 {
        ev_rows
            .into_iter()
            .filter_map(|r| {
                r.evidence_type
                    .map(|t| (t, r.count as f64 / ev_total as f64))
            })
            .collect()
    } else {
        HashMap::new()
    };

    // Extract topics from claim labels
    let mut topics: Vec<String> = claims
        .iter()
        .flat_map(|c| c.labels.iter().cloned())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    topics.sort();

    // Time range
    let first = claims.iter().map(|c| c.created_at).min();
    let last = claims.iter().map(|c| c.created_at).max();
    let time_range = first
        .zip(last)
        .map(|(f, l)| TimeRange { first: f, last: l });

    Ok(Json(EpistemicProfileResponse {
        agent_id: id,
        display_name: agent.display_name,
        claim_count,
        evidence_distribution,
        epistemic_status_distribution: status_distribution,
        mean_truth_value: mean_truth,
        refutation_rate,
        topics,
        time_range,
    }))
}

// =============================================================================
// UPDATE AGENT
// =============================================================================

/// Request to update an existing agent
#[derive(Deserialize)]
pub struct UpdateAgentRequest {
    pub display_name: Option<String>,
    pub labels: Option<Vec<String>>,
    pub orcid: Option<String>,
    pub ror_id: Option<String>,
    /// Reserved for future use
    pub properties: Option<serde_json::Value>,
    /// Whether the caller's OWN name is shown to everyone: `"public"` or
    /// `"group"` (migration 310, human-identity visibility spec section 8).
    /// Accepted only on the caller's own record, `claims:admin` included, and
    /// only from a person (a human principal); written through the audited
    /// self-service definer on a viewer-stamped transaction.
    #[serde(default)]
    pub profile_visibility: Option<String>,
}

/// Update an existing agent
///
/// PUT /api/v1/agents/:id
///
/// Updates mutable fields on an agent. The public key is immutable.
/// Caller must be the target agent (auth.agent_id == :id): row security
/// (`agents_self_update`) lets an agent's record be changed by that agent only,
/// so `claims:admin` adds nothing here.
///
/// # Errors
///
/// - 401 Unauthorized: Missing or invalid Bearer token
/// - 403 Forbidden: Missing scope or caller is not the target agent, whether or
///   not that agent exists
///
/// `profile_visibility` (`"public"` | `"group"`): 403 (PVS05) when the caller
/// is not a person; 400 for another value. A request carrying only that field
/// writes nothing else.
#[cfg(feature = "db")]
pub async fn update_agent(
    State(state): State<AppState>,
    ViewerExtractor(viewer): ViewerExtractor,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
    Json(request): Json<UpdateAgentRequest>,
) -> Result<Json<AgentResponse>, ApiError> {
    // Enforce scope unconditionally: a request with no AuthContext is refused
    let Some(axum::Extension(ref auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".to_string(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["agents:write"])?;
    if auth.agent_id != Some(id) {
        return Err(ApiError::Forbidden {
            reason: "can only mutate your own agent record".into(),
        });
    }

    // Checked before anything is written.
    let profile = match request.profile_visibility.as_deref() {
        None => None,
        Some(raw) => Some(epigraph_db::ProfileVisibility::parse(raw).ok_or_else(|| {
            ApiError::ValidationError {
                field: "profile_visibility".to_string(),
                reason: format!("{raw:?} is neither 'public' nor 'group'"),
            }
        })?),
    };

    // The opt-in is its own act, never mixed with a profile edit: the two run
    // on separate transactions, so a mixed body could commit the edit and then
    // have the opt-in refused. Refused before anything is written.
    let profile_only = profile.is_some();
    if profile_only
        && (request.display_name.is_some()
            || request.labels.is_some()
            || request.orcid.is_some()
            || request.ror_id.is_some())
    {
        return Err(ApiError::ValidationError {
            field: "profile_visibility".to_string(),
            reason: "set profile_visibility in a request of its own, with no other field".into(),
        });
    }

    let agent_id = AgentId::from_uuid(id);

    // The read and the profile edit share one transaction stamped with the
    // caller: `agents`' row security admits an update of the caller's own row.
    let mut tx = state.write_as(&viewer, "update_agent").await?;

    // Fetch existing agent (404 if not found)
    let mut agent = AgentRepository::get_by_id(&mut *tx, agent_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Agent".to_string(),
            id: id.to_string(),
        })?;

    // Apply partial updates
    if let Some(display_name) = request.display_name {
        agent.display_name = Some(display_name);
    }
    if let Some(labels) = request.labels {
        agent.labels = labels;
    }
    if let Some(orcid) = request.orcid {
        agent.orcid = Some(orcid);
    }
    if let Some(ror_id) = request.ror_id {
        agent.ror_id = Some(ror_id);
    }

    let updated = if profile_only {
        agent
    } else {
        // The row was just read, so an update that matches nothing was refused.
        AgentRepository::update(&mut *tx, &agent)
            .await
            .map_err(|e| match e {
                epigraph_db::DbError::NotFound { .. } => ApiError::Forbidden {
                    reason: "the database lets an agent's record be changed only by that agent; \
                             nothing was written"
                        .to_string(),
                },
                e => e.into(),
            })?
    };
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the agent update: {e}"),
    })?;

    // Migration 310's definer, on a transaction stamped from the caller: the
    // target is the stamped principal, which is `id` (checked above).
    if let Some(visibility) = profile {
        let mut tx = state.write_as(&viewer, "update_agent").await?;
        AgentRepository::set_profile_visibility_conn(&mut tx, visibility).await?;
        tx.commit().await.map_err(|e| ApiError::InternalError {
            message: format!("Failed to commit the profile visibility: {e}"),
        })?;
    }

    // Record provenance when OAuth2-authenticated
    if let Some(axum::Extension(ref auth)) = auth_ctx {
        let content_hash = blake3::hash(id.as_bytes());
        if let Err(e) = crate::middleware::provenance::record_provenance(
            &state,
            &viewer,
            auth,
            "agent",
            id,
            "update",
            content_hash.as_bytes(),
            &[],
            None,
        )
        .await
        {
            tracing::warn!(agent_id = %id, error = %e, "Failed to record agent update provenance");
        }
    }

    // The response is redacted by the rule on the caller's stamped read, as
    // `get_agent` is (review findings correctness#7, leaks#4a, tests#2): a
    // `claims:admin` caller editing ANOTHER agent must not be handed a name
    // the rule withholds from it, whatever the edit's own connection admits.
    let mut read = scoped_read(&state, &viewer, "update_agent").await?;
    let d = AgentDisclosureRepository::disclosure(&mut read, &[id]).await?;
    Ok(Json(redact_profile(updated, &d)))
}

/// Update an existing agent (placeholder - no database)
#[cfg(not(feature = "db"))]
pub async fn update_agent(
    State(_state): State<AppState>,
    Path(_id): Path<Uuid>,
    Json(_request): Json<UpdateAgentRequest>,
) -> Result<Json<AgentResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Agent updates require database".to_string(),
    })
}

/// Body of `POST /api/v1/admin/agents/:id/identity-links` (MCP
/// `link_agent_identity`, backlog 9e24553e).
#[derive(Debug, Deserialize)]
pub struct LinkAgentIdentityRequest {
    /// The document ingest's PERSON author record to link to the human `:id`.
    pub ingest_agent_id: Uuid,
    /// Why the two are the same person (recorded in the audit trail).
    pub reason: String,
}

/// Query of `DELETE /api/v1/admin/agents/:id/identity-links/:link_id`.
#[derive(Debug, Deserialize)]
pub struct UnlinkAgentIdentityQuery {
    /// Why the link is ended (recorded in the audit trail).
    pub reason: String,
}

/// Link a document ingest's PERSON author record to the registered human
/// `:id` (migration 371; MCP `link_agent_identity`).
///
/// POST /api/v1/admin/agents/:id/identity-links
///
/// `claims:admin` (the `RequireScopeAdmin` extractor, checked before anything
/// is read), and the database requires the caller's principal to be a live
/// instance admin. Runs migration 371's definer on a transaction stamped
/// from the caller (`epigraph_db::repos::agent::AgentIdentityLinkRepository`,
/// the code the tool runs). Display only: no edge, claim or signature is
/// written, and the link grants no write authority. 201 with
/// `{link_id, ingest_agent_id, human_agent_id}`. Refusals by kind (operator
/// ruling R-55), each with the definer's coded words: 400 (AIL02..AIL05, two
/// humans included), 403 (AIL01, and a token without `claims:admin`), 409
/// (AIL06, the record is already linked).
#[cfg(feature = "db")]
pub async fn link_agent_identity(
    State(state): State<AppState>,
    ViewerExtractor(viewer): ViewerExtractor,
    _admin: crate::middleware::bearer::RequireScopeAdmin,
    Path(id): Path<Uuid>,
    Json(request): Json<LinkAgentIdentityRequest>,
) -> Result<
    (
        axum::http::StatusCode,
        Json<epigraph_db::repos::agent::AgentIdentityLink>,
    ),
    ApiError,
> {
    let mut tx = state.write_as(&viewer, "link_agent_identity").await?;
    let link = epigraph_db::repos::agent::AgentIdentityLinkRepository::link_conn(
        &mut tx,
        &viewer,
        request.ingest_agent_id,
        id,
        &request.reason,
    )
    .await?;
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Failed to commit the identity link: {e}"),
    })?;
    Ok((axum::http::StatusCode::CREATED, Json(link)))
}

/// End the identity link `:link_id` of the human `:id` (migration 371; MCP
/// `unlink_agent_identity`). The row stays with its unlink recorded.
///
/// DELETE /api/v1/admin/agents/:id/identity-links/:link_id?reason=...
///
/// `claims:admin` and a live instance admin, as [`link_agent_identity`]. A
/// live link of another human is answered 404 and nothing is changed (the
/// definer's unlink is dropped uncommitted). 200 with the ended link.
/// Refusals, decided by the definer before the `:id` check: 400 (AIL02, and
/// AIL07 for an unknown link), 403 (AIL01), 409 (AIL08, already unlinked,
/// whichever human it named).
#[cfg(feature = "db")]
pub async fn unlink_agent_identity(
    State(state): State<AppState>,
    ViewerExtractor(viewer): ViewerExtractor,
    _admin: crate::middleware::bearer::RequireScopeAdmin,
    Path((id, link_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<UnlinkAgentIdentityQuery>,
) -> Result<Json<epigraph_db::repos::agent::AgentIdentityLink>, ApiError> {
    let mut tx = state.write_as(&viewer, "unlink_agent_identity").await?;
    let ended = epigraph_db::repos::agent::AgentIdentityLinkRepository::unlink_conn(
        &mut tx,
        link_id,
        &query.reason,
    )
    .await?;
    if ended.human_agent_id != id {
        // Dropped without a commit: the unlink is rolled back.
        return Err(ApiError::NotFound {
            entity: "IdentityLink".to_string(),
            id: link_id.to_string(),
        });
    }
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Failed to commit the identity unlink: {e}"),
    })?;
    Ok(Json(ended))
}

/// Body of `PUT /api/v1/admin/agents/:id/author-name` (MCP
/// `correct_author_name`).
#[derive(Debug, Deserialize)]
pub struct CorrectAuthorNameRequest {
    /// The author's name as it should read.
    pub name: String,
    /// Why it is corrected (recorded in the audit trail).
    pub reason: String,
}

/// Correct the name of `:id`, a public author record of a document ingest
/// (migration 556; MCP `correct_author_name`).
///
/// PUT /api/v1/admin/agents/:id/author-name
///
/// `claims:admin` and a live instance admin, as [`link_agent_identity`]. Only
/// the record's own name changes: no edge, claim, key or ORCID, and an ingest
/// goes on finding the author by what its documents gave. An author with an
/// ORCID stays listed on each paper under that paper's spelling. Audited with both names. 200
/// with `{agent_id, old_name, new_name}`. Refusals: 400 (AIL02 for an unusable
/// name or reason and for an id that is no public author record, AIL03 for a
/// record not known to be only one person's or that was merged), 403 (AIL01, and
/// a token without `claims:admin`). While admin scopes are armed the act asks
/// for an elevated session, which writes nothing, so nothing is corrected.
#[cfg(feature = "db")]
pub async fn correct_author_name(
    State(state): State<AppState>,
    ViewerExtractor(viewer): ViewerExtractor,
    _admin: crate::middleware::bearer::RequireScopeAdmin,
    Path(id): Path<Uuid>,
    Json(request): Json<CorrectAuthorNameRequest>,
) -> Result<Json<epigraph_db::AuthorNameCorrection>, ApiError> {
    let mut tx = state.write_as(&viewer, "correct_author_name").await?;
    let corrected = epigraph_db::IngestAuthorRepository::correct_name_conn(
        &mut tx,
        id,
        &request.name,
        &request.reason,
    )
    .await?;
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Failed to commit the corrected name: {e}"),
    })?;
    Ok(Json(corrected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_agent_response_from_agent() {
        let public_key = [42u8; ED25519_PUBLIC_KEY_BYTE_LENGTH];
        let agent = Agent::new(public_key, Some("Alice".to_string()));

        // Consume agent directly - no need to clone since we don't use it after
        let response: AgentResponse = agent.into();

        assert_eq!(response.display_name, Some("Alice".to_string()));
        assert_eq!(response.public_key.len(), ED25519_PUBLIC_KEY_HEX_LENGTH);
        assert!(response.public_key.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_parse_public_key_valid() {
        let valid_hex = "0".repeat(ED25519_PUBLIC_KEY_HEX_LENGTH);
        let result = parse_public_key(&valid_hex);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), [0u8; ED25519_PUBLIC_KEY_BYTE_LENGTH]);
    }

    #[test]
    fn test_parse_public_key_invalid_length() {
        let short_hex = "0".repeat(ED25519_PUBLIC_KEY_BYTE_LENGTH); // Half the required length
        let result = parse_public_key(&short_hex);
        assert!(result.is_err());
        match result.unwrap_err() {
            ApiError::ValidationError { field, .. } => {
                assert_eq!(field, "public_key");
            }
            _ => panic!("Expected ValidationError"),
        }
    }

    #[test]
    fn test_parse_public_key_invalid_hex() {
        let invalid_hex = "g".repeat(ED25519_PUBLIC_KEY_HEX_LENGTH);
        let result = parse_public_key(&invalid_hex);
        assert!(result.is_err());
    }

    #[test]
    fn test_reputation_response_serialization() {
        let response = AgentReputationResponse {
            agent_id: Uuid::nil(),
            display_name: Some("Test Agent".to_string()),
            reputation_score: 0.75,
            total_claims: 10,
            verified_claims: 7,
            claim_age_days_avg: 15.5,
        };

        let json = serde_json::to_value(&response).unwrap();

        assert_eq!(json["agent_id"], Uuid::nil().to_string());
        assert_eq!(json["display_name"], "Test Agent");
        assert_eq!(json["reputation_score"], 0.75);
        assert_eq!(json["total_claims"], 10);
        assert_eq!(json["verified_claims"], 7);
        assert_eq!(json["claim_age_days_avg"], 15.5);
    }

    #[test]
    fn test_new_agent_no_claims_gets_initial_reputation() {
        let calculator = ReputationCalculator::new();
        let reputation = calculator.calculate(&[]).unwrap();

        // New agents with no claims should get initial reputation of 0.5
        assert!(
            (reputation - 0.5).abs() < f64::EPSILON,
            "Expected initial reputation 0.5, got {}",
            reputation
        );
    }

    #[test]
    fn test_agent_response_includes_labels() {
        let mut agent = Agent::new([42u8; 32], Some("Dr. Smith".to_string()));
        agent.labels = vec!["person".to_string()];
        agent.orcid = Some("0000-0001-2345-6789".to_string());

        let response: AgentResponse = agent.into();
        assert_eq!(response.labels, vec!["person"]);
        assert_eq!(response.orcid, Some("0000-0001-2345-6789".to_string()));
        assert!(response.ror_id.is_none());
    }

    #[test]
    fn test_agent_list_params_defaults() {
        let json = "{}";
        let params: AgentListParams = serde_json::from_str(json).unwrap();

        assert_eq!(params.limit, 20);
        assert_eq!(params.offset, 0);
        assert!(params.label.is_none());
    }

    #[test]
    fn test_agent_claims_params_defaults() {
        let json = "{}";
        let params: AgentClaimsParams = serde_json::from_str(json).unwrap();

        assert_eq!(params.limit, 20);
        assert_eq!(params.offset, 0);
        assert!((params.min_truth - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_agent_claims_params_custom() {
        let json = r#"{"limit": 50, "offset": 10, "min_truth": 0.7}"#;
        let params: AgentClaimsParams = serde_json::from_str(json).unwrap();

        assert_eq!(params.limit, 50);
        assert_eq!(params.offset, 10);
        assert!((params.min_truth - 0.7).abs() < f64::EPSILON);
    }

    #[test]
    fn test_attributed_claim_response_serialization() {
        let now = chrono::Utc::now();
        let response = AttributedClaimResponse {
            claim: ClaimResponse {
                id: Uuid::nil(),
                content: "Test claim".to_string(),
                truth_value: 0.85,
                agent_id: Uuid::nil(),
                trace_id: None,
                created_at: now,
                updated_at: now,
                privacy_tier: None,
                encrypted_content: None,
                encryption_epoch: None,
                group_id: None,
                labels: Vec::new(),
                was_created: false,
                authored_by: None,
                retirement: None,
                candidate_state: None,
                visibility: None,
                owner_group_id: None,
                visibility_note: None,
            },
            attribution: serde_json::json!({
                "prov": "wasAttributedTo",
                "role": "author",
                "position": 0
            }),
        };

        let json = serde_json::to_value(&response).unwrap();

        // #[serde(flatten)] means claim fields are at top level
        assert_eq!(json["content"], "Test claim");
        assert_eq!(json["truth_value"], 0.85);
        assert_eq!(json["attribution"]["prov"], "wasAttributedTo");
        assert_eq!(json["attribution"]["role"], "author");
        assert_eq!(json["attribution"]["position"], 0);
    }

    #[test]
    fn epistemic_profile_response_serializes() {
        let mut evidence_dist = HashMap::new();
        evidence_dist.insert("testimonial".to_string(), 1.0);

        let resp = EpistemicProfileResponse {
            agent_id: Uuid::nil(),
            display_name: Some("Test Agent".to_string()),
            claim_count: 6,
            evidence_distribution: evidence_dist,
            epistemic_status_distribution: HashMap::new(),
            mean_truth_value: 0.226,
            refutation_rate: 0.833,
            topics: vec!["Iran".to_string()],
            time_range: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["claim_count"], 6);
        assert_eq!(json["evidence_distribution"]["testimonial"], 1.0);
    }
}
