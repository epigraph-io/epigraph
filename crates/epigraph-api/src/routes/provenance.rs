//! Provenance attachment endpoint.
//!
//! `POST /api/v1/claims/:id/provenance` attaches author/source provenance to a
//! claim in a single call: it wires up ATTRIBUTED_TO, AUTHORED and
//! AFFILIATED_WITH edges (creating organization agents as needed) and the
//! ingestion agent's WAS_ASSOCIATED_WITH.
//!
//! # Who may write it
//!
//! On a public claim every one of these edges has only public ends, so it is
//! world-owned: neither the claim's owner nor the writer could take it back.
//! On a group's claim they are the group's, the affiliation too: its
//! organization is then the group's own node (migration 405).
//! An ATTRIBUTED_TO / AUTHORED pair puts the claim in the author's mouth. So,
//! on ONE transaction stamped with the caller's viewer, and before anything
//! is written:
//!
//! * the caller needs `claims:write` and `edges:write`, and must be a live
//!   writer of the claim's OWNING GROUP
//!   (`GroupMembershipRepository::owner_group_control_conn`, ownership P1:
//!   teams own, writers get credit), whoever filed the claim. A filer that no
//!   longer writes the group is refused like anyone else. There is no
//!   `claims:admin` arm here, as there was none before;
//! * each author must resolve to an agent the caller is or operates. A third
//!   party's authorship is not written here: there is no document to hang
//!   it on, so it cannot be recorded the way the document ingest records a
//!   named person (`authored -> paper`, pending their countersignature).
//!   The request is refused (403) naming the author, and points there;
//! * the ingestion agent must be the caller or an agent it operates.
//!
//! An author that names a system identity is refused (400) before either.

use crate::errors::ApiError;
use crate::middleware::bearer::{AuthContext, ViewerExtractor};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

use epigraph_core::Agent;
use epigraph_crypto::did_key::{author_name_identity, did_key_for_author, normalize_author_name};
use epigraph_db::{AgentRepository, ClaimRepository, EdgeRepository, IngestAuthorRepository};

// =============================================================================
// REQUEST / RESPONSE TYPES
// =============================================================================

/// A single author entry in the provenance request.
#[derive(Debug, Deserialize)]
pub struct AuthorEntry {
    pub name: String,
    #[serde(default)]
    pub orcid: Option<String>,
    #[serde(default)]
    pub affiliations: Option<Vec<String>>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub is_corresponding: Option<bool>,
    #[serde(default)]
    pub position: Option<i32>,
}

/// Request body for `POST /api/v1/claims/:id/provenance`.
#[derive(Debug, Deserialize)]
pub struct ProvenanceRequest {
    /// Authors of the source material
    pub authors: Vec<AuthorEntry>,
    /// Source DOI or URL
    #[serde(default)]
    pub source_url: Option<String>,
    /// Digital agent DID that performed the ingestion (e.g., EpiClaw's DID)
    #[serde(default)]
    pub ingestion_agent_id: Option<Uuid>,
}

/// Result for a single author agent created/found.
#[derive(Debug, Serialize)]
pub struct AuthorAgentResult {
    pub agent_id: Uuid,
    pub name: String,
    pub did_key: String,
    /// `true` if a new agent was created, `false` if existing.
    pub created: bool,
}

/// Result for a single organization agent created/found.
#[derive(Debug, Serialize)]
pub struct OrgAgentResult {
    pub agent_id: Uuid,
    pub name: String,
    pub created: bool,
}

/// Response body for `POST /api/v1/claims/:id/provenance`.
#[derive(Debug, Serialize)]
pub struct ProvenanceResponse {
    pub claim_id: Uuid,
    pub author_agents: Vec<AuthorAgentResult>,
    pub organization_agents: Vec<OrgAgentResult>,
    pub edges_created: usize,
}

// =============================================================================
// HANDLER
// =============================================================================

/// The refusal for an author the caller does not speak for.
pub const THIRD_PARTY_AUTHOR_REFUSAL: &str =
    "may name as an author only itself or an agent it operates through a live binding: \
     this route has no document to record a third party's authorship on. Ingest the \
     document (ingest_document / ingest_document_spine), which records a named person's \
     authorship of the paper as pending their countersignature; nothing was written";

fn db_error(e: impl std::fmt::Display) -> ApiError {
    ApiError::DatabaseError {
        message: e.to_string(),
    }
}

/// A failed write of a `what`: 403 when the database refused it.
///
/// The answer names no group: a public claim's organization has no owning
/// group, and a missing table grant has the same SQLSTATE (`42501`) as a policy
/// refusal. The database's own text, which tells the two apart, is logged.
fn refused_or_failed(e: epigraph_db::DbError, what: &str) -> ApiError {
    if crate::errors::db_is_insufficient_privilege(&e) {
        tracing::warn!(what, error = %e, "the database refused a provenance write");
        ApiError::Forbidden {
            reason: format!("the database refused to write this {what}; nothing was written"),
        }
    } else {
        db_error(e)
    }
}

/// Attach author/source provenance to a claim.
///
/// `POST /api/v1/claims/:id/provenance`
///
/// Refuses (403, nothing written) a caller that does not write the claim's
/// owning group (`not_owner`, rule `not_claim_writer`), an author the caller
/// is not and does not operate, and an ingestion agent the caller does not
/// speak for; see the module doc. On
/// success writes ATTRIBUTED_TO and AUTHORED for each author, AFFILIATED_WITH
/// for each author's affiliation (creating the organization agent when it is
/// absent, as the owning group's own node when the claim is a group's) and the
/// ingestion agent's WAS_ASSOCIATED_WITH, all or nothing.
pub async fn set_provenance(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<AuthContext>>,
    Path(claim_id): Path<Uuid>,
    Json(request): Json<ProvenanceRequest>,
) -> Result<Json<ProvenanceResponse>, ApiError> {
    let Some(axum::Extension(ref auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".into(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["claims:write", "edges:write"])?;
    let Some(caller) = auth.agent_id else {
        return Err(ApiError::Forbidden {
            reason: "attaching provenance needs an agent principal; nothing was written".into(),
        });
    };

    // ONE transaction stamped with the caller's viewer: the claim read, every
    // authority check, the agent lookups and every write.
    let mut tx = state.write_as(&viewer, "set_provenance").await?;

    // ── 1. The claim, as the caller sees it, and its owning group ────────
    let Some((_, owner_group)) = ClaimRepository::write_target_of(&mut *tx, &viewer, claim_id)
        .await
        .map_err(db_error)?
    else {
        return Err(ApiError::NotFound {
            entity: "claim".to_string(),
            id: claim_id.to_string(),
        });
    };

    // ── 1b. A system identity is never an author (migration 148) ─────────
    // Refused: the legacy public-constant key of a system role, and any
    // author that resolves to a REGISTERED system agent under another key.
    // The key is derived with the loop's exact arguments, so an empty ORCID
    // falls back to the name exactly as it does there.
    let registered_system_agents = if request.authors.is_empty() {
        Vec::new()
    } else {
        epigraph_db::SystemAgentRepository::registered_agent_ids(&mut tx)
            .await
            .map_err(db_error)?
    };
    let mut resolved: Vec<(Option<Uuid>, String)> = Vec::new();
    for author in &request.authors {
        let (did, public_key) = did_key_for_author(author.orcid.as_deref(), &author.name);
        let existing = AgentRepository::get_by_public_key(&mut *tx, &public_key)
            .await
            .map_err(db_error)?
            .map(|a| Uuid::from(a.id));
        let refused = epigraph_db::is_reserved_author_key(&public_key)
            || existing.is_some_and(|id| registered_system_agents.contains(&id));
        if refused {
            return Err(ApiError::ValidationError {
                field: "authors".to_string(),
                reason: format!(
                    "author {:?} names a system agent's identity; a claim cannot be attributed \
                     to a system identity. Nothing was written",
                    author.name
                ),
            });
        }
        resolved.push((existing, did.to_string()));
    }

    // ── 1b2. Control of the claim is control of its owning group ─────────
    // Asked on THIS transaction, for the viewer's principal: a live writer of
    // the owning group that the stamp also writes. Authorship admits nothing
    // (ownership P1), and the answer does not depend on the database login.
    // It runs after the request's own validation (1b, a 400), where the filer
    // check it replaces ran.
    let held = match viewer.principal() {
        Some(principal) => epigraph_db::GroupMembershipRepository::owner_group_control_conn(
            &mut tx,
            principal,
            owner_group,
            epigraph_db::ControlVerb::Content,
        )
        .await
        .map_err(db_error)?,
        None => None,
    };
    if !epigraph_db::Control::Writer.admits(held) {
        // Not the shared `not_claim_writer_message`: that one offers
        // `claims:admin` as a way in, and this route has no admin arm.
        return Err(ApiError::ClaimNotWritable {
            claim_id,
            message: format!(
                "cannot attach provenance to claim {claim_id}: the caller holds no admin or \
                 writer membership in the group that owns it (authorship alone is not write \
                 authority); nothing was written"
            ),
        });
    }

    // ── 1c. Who the caller may speak for (credit integrity) ──────────────
    // Write control came from the owning group above; WHOSE NAME the edges
    // put on the claim is still the caller's own or an agent it operates.
    let mut asked: Vec<Uuid> = resolved.iter().filter_map(|(id, _)| *id).collect();
    asked.extend(request.ingestion_agent_id);
    let speaks = AgentRepository::speaks_for(&mut *tx, caller, &asked)
        .await
        .map_err(db_error)?;
    for (author, (id, _)) in request.authors.iter().zip(&resolved) {
        if !id.is_some_and(|id| speaks.contains_key(&id)) {
            return Err(ApiError::Forbidden {
                reason: format!(
                    "author {:?}: the caller {THIRD_PARTY_AUTHOR_REFUSAL}",
                    author.name
                ),
            });
        }
    }
    if let Some(ingestion) = request.ingestion_agent_id {
        if !speaks.contains_key(&ingestion) {
            return Err(ApiError::Forbidden {
                reason: "the ingestion agent must be the caller or an agent it operates \
                         through a live binding; nothing was written"
                    .into(),
            });
        }
    }

    let refused = |e: epigraph_db::DbError| refused_or_failed(e, "provenance edge");
    let mut author_results: Vec<AuthorAgentResult> = Vec::new();
    let mut edges_created: usize = 0;
    // Track (affiliation_name → Vec<agent_uuid>) for AFFILIATED_WITH edges
    let mut affiliation_map: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();

    // ── 2. Each author: ATTRIBUTED_TO and AUTHORED ───────────────────────
    for (author, (id, did_str)) in request.authors.iter().zip(resolved) {
        // Every author was checked above, so it exists.
        let Some(agent_id) = id else {
            continue;
        };
        let attr_props = serde_json::json!({
            "prov": "wasAttributedTo",
            "role": "author",
            "position": author.position,
            "is_corresponding": author.is_corresponding,
        });
        EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            claim_id,
            "claim",
            agent_id,
            "agent",
            "ATTRIBUTED_TO",
            Some(attr_props),
            None,
            None,
        )
        .await
        .map_err(refused)?;
        edges_created += 1;

        let authored_props = serde_json::json!({
            "prov": "authored",
            "position": author.position,
        });
        EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            agent_id,
            "agent",
            claim_id,
            "claim",
            "AUTHORED",
            Some(authored_props),
            None,
            None,
        )
        .await
        .map_err(refused)?;
        edges_created += 1;

        if let Some(ref affiliations) = author.affiliations {
            for aff in affiliations {
                affiliation_map
                    .entry(aff.clone())
                    .or_default()
                    .push(agent_id);
            }
        }

        author_results.push(AuthorAgentResult {
            agent_id,
            name: author.name.clone(),
            did_key: did_str,
            created: false,
        });
    }

    // ── 3. Organizations: AFFILIATED_WITH from each (spoken-for) author ──
    let mut org_results: Vec<OrgAgentResult> = Vec::new();
    // Whose nodes the organizations are: a group claim's are its owning
    // group's, a public claim's the public ones.
    let claim_scope = if affiliation_map.is_empty() {
        None
    } else {
        let tenancy = ClaimRepository::tenancy_of_conn(&mut tx, &viewer, &[claim_id])
            .await
            .map_err(db_error)?;
        let Some((_, visibility, owner)) = tenancy.into_iter().next() else {
            return Err(ApiError::NotFound {
                entity: "claim".to_string(),
                id: claim_id.to_string(),
            });
        };
        (visibility != "public").then_some(owner)
    };
    // In one order for every request, by the name each node is keyed by and not
    // by its spelling: of two requests creating the same nodes one then waits
    // for the other, and neither for a node the other waits to create.
    let mut affiliations: Vec<(&String, &Vec<Uuid>)> = affiliation_map.iter().collect();
    affiliations.sort_by_cached_key(|(name, _)| org_node_name(claim_scope, name));
    for (aff_name, author_agent_ids) in affiliations {
        let (org_agent_id, org_created) =
            find_or_create_org_agent(&mut tx, claim_scope, aff_name).await?;
        for &author_id in author_agent_ids {
            EdgeRepository::create_signed_conn(
                &mut tx,
                state.edge_signing_key(),
                author_id,
                "agent",
                org_agent_id,
                "agent",
                "AFFILIATED_WITH",
                Some(serde_json::json!({ "prov": "affiliation" })),
                None,
                None,
            )
            .await
            .map_err(refused)?;
            edges_created += 1;
        }
        org_results.push(OrgAgentResult {
            agent_id: org_agent_id,
            name: aff_name.clone(),
            created: org_created,
        });
    }

    // ── 4. Ingestion agent edge ─────────────────────────────────────────
    if let Some(ingestion_id) = request.ingestion_agent_id {
        EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            claim_id,
            "claim",
            ingestion_id,
            "agent",
            "WAS_ASSOCIATED_WITH",
            Some(serde_json::json!({
                "prov": "wasAssociatedWith",
                "role": "ingestion_agent",
            })),
            None,
            None,
        )
        .await
        .map_err(refused)?;
        edges_created += 1;
    }

    tx.commit().await.map_err(db_error)?;

    Ok(Json(ProvenanceResponse {
        claim_id,
        author_agents: author_results,
        organization_agents: org_results,
        edges_created,
    }))
}

// =============================================================================
// HELPERS
// =============================================================================

/// The name an organization's node is keyed by, in `claim_scope`'s group or
/// (`None`) among the public nodes.
fn org_node_name(claim_scope: Option<Uuid>, org_name: &str) -> String {
    match claim_scope {
        Some(_) => author_name_identity(org_name),
        None => normalize_author_name(org_name),
    }
}

/// Find an organization's agent, or create one, on the handler's stamped
/// transaction.
///
/// With no `claim_scope` (a public claim) it is the public node under the
/// name's deterministic public key. For a group's claim it is that group's own
/// node: a public row and its `agent.registered` event show every reader the
/// name, and an edge to the public node shows them the affiliation.
///
/// Returns `(agent_id, created)`.
async fn find_or_create_org_agent(
    conn: &mut sqlx::PgConnection,
    claim_scope: Option<Uuid>,
    org_name: &str,
) -> Result<(Uuid, bool), ApiError> {
    let refused = |e: epigraph_db::DbError| refused_or_failed(e, "organization");
    if let Some(group) = claim_scope {
        return AgentRepository::find_or_create_group_organization_conn(conn, group, org_name)
            .await
            .map_err(refused);
    }
    let canonical = format!("org:{}", normalize_author_name(org_name));

    // The org's deterministic key. Only its PUBLIC half is used: the private
    // half is computable from the org name, so the node is an identifier and
    // is stored as `seed-derived`, never a signer (backlog bfc2eff8).
    let public_key = epigraph_crypto::did_key::keypair_from_name(&canonical).public_key();

    if let Some(existing) = AgentRepository::get_by_public_key(&mut *conn, &public_key)
        .await
        .map_err(db_error)?
    {
        return Ok((existing.id.into(), false));
    }
    // Another request may be creating it: wait for that one, and look again.
    let lock = IngestAuthorRepository::name_lock(None, &canonical);
    IngestAuthorRepository::lock_identities_conn(&mut *conn, &[lock])
        .await
        .map_err(db_error)?;
    if let Some(existing) = AgentRepository::get_by_public_key(&mut *conn, &public_key)
        .await
        .map_err(db_error)?
    {
        return Ok((existing.id.into(), false));
    }

    let mut agent = Agent::new(public_key, Some(canonical));
    agent.labels = vec!["organization".to_string()];
    let created = AgentRepository::create_seed_derived_conn(conn, &agent)
        .await
        .map_err(refused)?;
    Ok((created.id.into(), true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct FakeDbError(&'static str);
    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("permission denied for table agents")
        }
    }
    impl std::error::Error for FakeDbError {}
    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            "permission denied for table agents"
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(std::borrow::Cow::Borrowed(self.0))
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    /// Only `42501` is a 403, and its text claims no owning group and leaves
    /// the database's text to the log.
    #[test]
    fn a_refused_write_is_a_403_that_names_no_group() {
        let failed = |code| epigraph_db::DbError::QueryFailed {
            source: sqlx::Error::Database(Box::new(FakeDbError(code))),
        };
        match refused_or_failed(failed("42501"), "organization") {
            ApiError::Forbidden { reason } => assert_eq!(
                reason,
                "the database refused to write this organization; nothing was written"
            ),
            other => panic!("a refused write must be Forbidden: {other:?}"),
        }
        let other = refused_or_failed(failed("40P01"), "organization");
        assert!(matches!(other, ApiError::DatabaseError { .. }), "{other:?}");
    }
}
