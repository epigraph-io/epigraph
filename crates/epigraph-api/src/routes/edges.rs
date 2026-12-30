//! Edge creation and query API
//!
//! Provides REST endpoints for creating and querying edges (relationships)
//! between entities in the epistemic knowledge graph.
//!
//! - `POST /api/v1/edges` — Create a new edge
//! - `GET /api/v1/edges` — Query edges by source, target, or relationship
//! - `GET /api/v1/claims/:id/neighborhood` — Get 2-hop subgraph around a claim
//!
//! Every route in this module is registered on the `protected` router and
//! requires an OAuth2 Bearer token (PR-03). The `(public)` annotations that
//! used to sit on the two reads above were accurate until the router
//! inversion; they are removed rather than corrected because "protected" is
//! now the module-wide default and an exception would be the thing worth
//! annotating.
//!
//! # Tenancy: the read handlers (shard 6) and the write handlers (W12b) are converted
//!
//! Conversion shard 6. `list_edges`, `claim_neighborhood`, `graph_edges`,
//! `graph_full`, `get_evidence`, `claim_provenance` and `evidence_by_relationship`
//! each serve their whole request on one viewer-stamped connection from
//! [`AppState::read_as`]. Every repo function they reach already spliced the
//! viewer; what changed is which connection carries the session GUCs the
//! `edges`, `claims`, `evidence` and `reasoning_traces` policies read.
//!
//! **Seven, not the six the shard was sized for.** `evidence_by_relationship` was
//! filed unconvertible on the ground that it is an unrouted private helper, and
//! that is true of the symbol and false of the reachability: it is called from
//! exactly two production sites, `supporting_evidence` and
//! `contradicting_evidence`, both routed GETs, and it already receives their
//! `&Viewer` as an explicit parameter — which is the same two values `read_as`
//! needs. It converts in place, with no signature change.
//!
//! The other two private helpers named alongside it, `is_valid_entity_type` and
//! `entity_exists`, are genuinely blocked and the blocker is the HANDLER: their
//! only production caller is `create_edge`, a POST, and neither receives a
//! `Viewer` from anywhere.
//!
//! Two route-layer helpers changed shape so their bodies could run on the
//! caller's connection rather than reaching for a pool of their own:
//! `graph_query_utils::load_subgraph_conn` and the nested
//! `build_evidence_chains` here take `&mut PgConnection`. Both take a connection
//! whose stamping they cannot verify, and both say so.
//!
//! # The write handlers are stamped too (batch W12b, migration 120)
//!
//! `create_edge`, `create_hierarchical_edge`, `patch_edge`, `delete_edge` and
//! `relate_claims`, and the two helpers `create_edge` reaches
//! (`is_valid_entity_type`, `entity_exists`), each run their reads and their
//! write on ONE transaction stamped with the caller's viewer
//! ([`AppState::write_as`], i.e. `ScopedPool::begin_as`). Operator decision D8
//! owns an edge between two public claims by its WRITER's group, and on the
//! unstamped pool there was no writer: every HTTP-created public edge was
//! world-owned (administrative from birth), and on the application role the
//! owner's own patch and retract matched zero rows. Stamped, the caller owns
//! its edge, a mixed or private edge is decided by the caller's writable set
//! (42501 -> 403), and a patch or retract of a VISIBLE edge the caller does not
//! own answers `403 not_owner` naming the rule ([`ApiError::EdgeNotOwned`]).
//! An invisible edge still answers 404.
//!
//! Each of the five first records its call (`record_write_call`), and all but
//! `create_hierarchical_edge` leave their events and `provenance_log` row on the
//! write's own transaction through `epigraph_db::WriteRecord`, the helper the
//! MCP edge tools use (backlog 49efaec1). `create_edge`'s DS recomputation runs
//! after the commit on a second caller-stamped transaction.
//!
//! The five converted handlers take `ViewerExtractor`, which refuses a request
//! with no `AuthContext`; their `edges:write` scope check and their provenance
//! blocks are therefore unconditional (`let Some(..) = auth_ctx else { return
//! Err(Unauthorized) }`), and this file has no row left in
//! `viewer_route_table_lint.rs`'s `FAIL_OPEN_SCOPE_SITES` or
//! `AUTH_OPTIONAL_PROVENANCE_SITES`. The routes sit behind
//! `bearer_auth_middleware` either way, so this is not an auth-posture change.
//!
//! [`ApiError::EdgeNotOwned`]: crate::errors::ApiError::EdgeNotOwned
//! [`AppState::write_as`]: crate::AppState::write_as
//!
//! `get_evidence` and `claim_provenance` hold no inline `edges` query: both read
//! their edges through `EvidenceRepository`, with the shared edge predicate.
//!
//! [`AppState::read_as`]: crate::AppState::read_as

use crate::errors::ApiError;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use epigraph_db::{EdgeEnd, EdgeRepository, IncidentEdges};

/// Valid relationship types for edge creation.
///
/// Matched byte-exactly EXCEPT for the case-folded relationships
/// (`epigraph_core::edge::relationships::CASE_FOLDED_RELATIONSHIPS`:
/// `supports`, `contradicts`, `corroborates`, `refutes`), which are listed in
/// their lower-case canonical spelling, accepted in any ASCII case and STORED
/// lower case ([`is_valid_relationship`], `create_edge`). Before, this list held
/// `SUPPORTS` / `CONTRADICTS` / `CORROBORATES` and refused the lower-case
/// `contradicts` / `corroborates` MCP `link_epistemic` writes, so one
/// relationship lived in two spellings (backlog 3ce5e00c).
///
/// `supersedes` is not here in any spelling (supersede SPEC K12a, ruling R-132
/// "supersedes = revision only"): the lineage edge is written only by the
/// supersession act, which retires the claim it names in the same
/// transaction. `create_edge` refuses it by name ([`SUPERSEDES_ACT_ONLY`]).
///
/// `AUTHORED` is not here either, in any spelling but the lower-case
/// `authored` (backlog 5fb527c4): the record of who wrote or restated a claim
/// is written only by the act that does (`epigraph_db::authored_act`), and
/// `create_edge` refuses it by name (`epigraph_db::AUTHORED_ACT_ONLY_REFUSAL`).
///
/// `CORROBORATED` is not here in any spelling (ownership spec P4): the record
/// of an agent re-asserting a claim is written only by the re-assertion act
/// (`epigraph_db::corroborated_act`), and `create_edge` refuses it by name
/// (`epigraph_db::CORROBORATED_ACT_ONLY_REFUSAL`).
///
/// The equivalence pair (backlog c64875db): `SAME_MEANING_AS` is the
/// belief-neutral identity link and the lower-case `equivalent_to` is evidence
/// of equivalence (the `edges_auto_factor` trigger gives it an
/// `evidential_support` BP factor). The legacy `EQUIVALENT_TO`, which differed
/// from the evidential spelling only by case, is not here: `create_edge`
/// refuses it, in every spelling but the evidential one, by name
/// (`epigraph_core::edge::relationships::EQUIVALENT_TO_NOT_WRITTEN`).
/// Existing `EQUIVALENT_TO` rows are not modified.
const VALID_RELATIONSHIPS: &[&str] = &[
    "supports",
    "contradicts",
    "corroborates",
    "refutes",
    "relates_to",
    "generalizes",
    "specializes",
    "elaborates",
    "authored_by",
    "derived_from",
    "uses_evidence",
    "challenges",
    "generated",
    "attributed_to",   // prov:wasAttributedTo — Claim → Author Agent
    "associated_with", // prov:wasAssociatedWith — Activity → Author Agent
    // Structural verbs from the relation registry (backlog 0bd0d926), typed on
    // write by `epigraph_core::relation_registry::write_refusal`.
    "used",     // prov:used — activity/experiment → source_artifact or instrument agent
    "based_on", // prov:wasDerivedFrom — source_artifact → source_artifact
    // DS/DEKG edge types (created by submit_evidence, perspective/community handlers)
    "WITHIN_FRAME",
    "SCOPED_BY",
    "PERSPECTIVE_OF",
    "MEMBER_OF",
    "GENERATED_BY",
    "CONTRIBUTES_TO",
    "DERIVED_FROM",
    "RELATES_TO",
    // Political network monitoring edge types (migration 053)
    "ORIGINATED_BY",    // Claim first publicly asserted by agent
    "AMPLIFIED_BY",     // Agent repeated/endorsed existing claim
    "COORDINATED_WITH", // Two claims flagged as potentially coordinated
    "USES_TECHNIQUE",   // Claim employs a propaganda technique
    "MIRROR_NARRATIVE", // Two coalitions are structural mirrors
    // PROV-O agent relationship types (migration 060)
    "AFFILIATED_WITH", // person → organization (temporal)
    "EMPLOYED_BY",     // person → organization (temporal)
    "OPERATED_BY",     // software_agent/instrument → person (prov:actedOnBehalfOf)
    "MANUFACTURED_BY", // instrument → organization
    // Ingestion and cross-source edge types (used by Python migration scripts)
    "alternative_of", // claim → claim (alternative formulation; spec 2026-05-27)
    "asserts",        // paper → claim (paper asserts a claim)
    "same_source",    // claim → claim (same source document)
    "decomposes_to",  // claim → claim (atomic decomposition)
    // Closure basis: resolution claim → the claims that justified closing a
    // backlog item. Written by MCP `resolve_backlog_item`; registered here so
    // the same edge can be asserted and inspected over HTTP. One constant,
    // shared with the MCP tool, because this list is matched case-sensitively
    // outside the case-folded four. claim → claim (closure basis; reopenable
    // via supersede).
    epigraph_auth::relationships::JUSTIFIES_RELATIONSHIP,
    "section_follows", // claim → claim (sibling section ordering within a document)
    "continues_argument", // claim → claim (sibling paragraph ordering within a section)
    "same_as",         // claim → claim (deduplication identity)
    "ATTRIBUTED_TO",   // claim → agent (prov:wasAttributedTo)
    "refines",         // claim → claim (refinement)
    "cites",           // claim → claim (citation link)
    "qualifies",       // claim → claim (scope caveat; belief-neutral, lower-case only)
    "SAME_MEANING_AS", // claim → claim (identity; belief-neutral; upper case only)
    "equivalent_to",   // claim → claim (evidence of equivalence; BP factor)
    "shifted_to",      // claim → claim (temporal succession; belief-neutral)
    "revises",         // claim → claim (concurrent branch from common ancestor)
    "enables",         // claim → claim (enablement)
    "has_method_capability", // method → capability (method graph)
    "interpreted_by",  // claim → agent (interpretation provenance)
    "concludes",       // trace → claim (reasoning conclusion)
    "HAS_TRACE",       // claim → trace (reasoning trace link)
    // AI development patterns — context persistence, issue generation, observability
    "OBSERVED_DURING", // claim → claim (design decision observed during feature work)
    "INFORMS",         // claim → claim (decision informs future work)
    "BLOCKS",          // claim → claim (backlog item blocks another)
    "GOVERNS",         // claim → claim (convention governs a system/scope)
    "FAILED_TO_COMPLETE", // claim → claim (agent failed to complete a task)
    "RESOLVED_BY",     // claim → claim (plugin mod resolved by upstream release)
    // Synthesis (PROV-O), used by episcience paper-synthesis pipeline
    "WAS_DERIVED_FROM", // synthesis → claim (prov:wasDerivedFrom)
    "REFINES", // synthesis → synthesis (upper-case form; lower-case "refines" above is claim → claim refinement)
    "COMPOSED_OF", // synthesis → synthesis (prereq composition)
    "METHODOLOGY", // claim → claim (methodology relation, traversal)
    "INSTANTIATES", // claim → claim (paper claim is an instance of textbook concept; cross-source anchor 2026-05-18-cross-source-anchor §3)
];

/// Whether `s` is a registered entity type, per the in-process registry cache.
///
/// The registry (`entity_types` table, cached in `AppState::entity_type_cache`)
/// is the single source of truth: `is_valid_entity_type` (validity) and
/// `entity_exists` (existence) both resolve through this ONE cache, so the two
/// can never drift.
///
/// READ-THROUGH-ON-MISS (multi-replica correctness): a cache miss re-fetches
/// from the `entity_types` table and populates the cache, so a type registered
/// on replica A resolves on replica B without a restart. This MUST mirror
/// `entity_exists`' read-through — otherwise the `create_edge` validity gate
/// (which runs first) would 400 an A-registered type on B before
/// `entity_exists` is ever reached, making its read-through dead code for that
/// path. Hence this is `async`.
///
/// `conn` is the caller's connection: `create_edge`'s viewer-stamped write
/// transaction (migration 120 converted the handler onto
/// `ScopedPool::begin_as`). The registry read runs under a SAVEPOINT, because
/// its failure is swallowed (`false`) and an unsavepointed failure would abort
/// the enclosing transaction.
#[cfg(feature = "db")]
pub async fn is_valid_entity_type(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    s: &str,
) -> bool {
    use sqlx::Acquire as _;
    // Fast path: sync cache hit.
    if state
        .entity_type_cache
        .read()
        .map(|cache| cache.contains_key(s))
        .unwrap_or(false)
    {
        return true;
    }

    // Miss: read-through from the registry and populate the cache on hit, so the
    // subsequent `entity_exists` gets a cache hit rather than a second lookup.
    let Ok(mut sp) = conn.begin().await else {
        tracing::error!(entity_type = %s, "could not open a savepoint for the registry read");
        return false;
    };
    let read = epigraph_db::EntityTypeRepository::get_by_name_conn(&mut sp, s).await;
    let released = if read.is_ok() {
        sp.commit().await
    } else {
        sp.rollback().await
    };
    if let Err(e) = released {
        tracing::error!(entity_type = %s, error = %e, "registry read savepoint did not close");
        return false;
    }
    match read {
        Ok(Some((name, fetched))) => {
            if let Ok(mut cache) = state.entity_type_cache.write() {
                cache.entry(name).or_insert(fetched);
            }
            true
        }
        Ok(None) => false, // genuinely unregistered
        Err(e) => {
            tracing::error!(
                entity_type = %s,
                error = %e,
                "entity_types read-through lookup failed in is_valid_entity_type"
            );
            false
        }
    }
}

/// Sorted list of registered entity-type names, for validation error messages.
#[cfg(feature = "db")]
fn valid_entity_type_names(state: &AppState) -> Vec<String> {
    let mut names: Vec<String> = state
        .entity_type_cache
        .read()
        .map(|cache| cache.keys().cloned().collect())
        .unwrap_or_default();
    names.sort();
    names
}

/// Postgres-identifier guard: `^[a-z_][a-z0-9_]*$` AND length ≤ 63.
///
/// Defense-in-depth for the dynamic-SQL path in `entity_exists`: even though
/// the `entity_types` CHECK regexes constrain identifiers at rest, a doctored
/// cache entry must never reach string interpolation without re-passing this.
#[cfg(feature = "db")]
pub(crate) fn is_pg_ident(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let mut chars = s.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_lowercase() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Sensitive tables a registered (non-core) entity type may NEVER point at.
///
/// `is_pg_ident` alone is authorization-blind: a well-formed identifier can name
/// a secrets table (`oauth_clients`, `refresh_tokens`, …). Without this guard a
/// caller holding `entity-types:write` could register a non-core type targeting
/// `oauth_clients`, then use `POST /api/v1/edges` as a row-existence /
/// column-enumeration oracle against it (201 if the row exists, 404 if not).
/// Registration is denied (400) for these, AND `entity_exists` re-checks them
/// for non-core entries (defense in depth) before building any SQL.
///
/// Grepped from the migrations (`CREATE TABLE … {oauth_*,refresh_tokens,
/// security_events,agent_keys,authorizers,authorization_votes}`), all of which
/// carry a `uuid id` PK and would otherwise be a viable oracle target.
#[cfg(feature = "db")]
pub(crate) const SENSITIVE_TABLES: &[&str] = &[
    "oauth_clients",
    "oauth_authorization_codes",
    "oauth_authorize_sessions",
    "refresh_tokens",
    "agent_keys",
    "security_events",
    "authorizers",
    "authorization_votes",
];

/// Whether registering / existence-checking `table` in `schema` is permitted for
/// a NON-core entity type. Enforces the spec's least-privilege posture:
/// registration is pinned to the `public` schema and forbidden from naming any
/// [`SENSITIVE_TABLES`] entry. Core (migration-seeded, trusted) entries are NOT
/// subject to this — callers gate on `is_core` before invoking it, so seeded
/// core types (e.g. `agent -> agents`) are never affected.
#[cfg(feature = "db")]
pub(crate) fn is_registrable_target(schema: &str, table: &str) -> bool {
    schema == "public" && !SENSITIVE_TABLES.contains(&table)
}

/// Whether `POST /api/v1/edges` accepts `s`: byte-exact against
/// [`VALID_RELATIONSHIPS`], except that a case-folded relationship is accepted
/// in any ASCII case (it is stored as `canonical_relationship(s)`).
pub fn is_valid_relationship(s: &str) -> bool {
    VALID_RELATIONSHIPS.contains(&epigraph_core::edge::relationships::canonical_relationship(
        s,
    ))
}

/// The refusal for a generic edge write of `supersedes` in any spelling
/// (supersede SPEC K12a, ruling R-132): the generic create and the staged
/// promote answer it, so a lineage edge never exists without the retirement it
/// records. The shared text every generic writer answers
/// (`epigraph_core::edge::relationships::SUPERSEDES_ACT_ONLY`).
pub const SUPERSEDES_ACT_ONLY: &str = epigraph_core::edge::relationships::SUPERSEDES_ACT_ONLY;

/// Whether `s` is the lineage relationship, in any ASCII case: the shared
/// predicate (`epigraph_core::edge::relationships::is_lineage_relationship`).
#[must_use]
pub fn is_lineage_relationship(s: &str) -> bool {
    epigraph_core::edge::relationships::is_lineage_relationship(s)
}

/// Trigger DS recomputation on the target claim when an epistemic edge is
/// created OR re-asserted.
///
/// Delegates to `epigraph_engine::edge_factor::auto_wire_edge_if_epistemic`,
/// which files the BBA on the canonical `binary_truth` frame (on a hypothesis
/// target, its status frame: backlog 4146768d) and uses the `RestrictionKind`
/// transmission factors per `RestrictionProfile::scientific()`. Then runs
/// 1-hop propagation to dependents (reasoning-trace input chain) — an
/// HTTP-only concern that doesn't belong in the engine factor module.
///
/// `was_created` is passed straight through to the engine gate rather than
/// hardcoded — the engine no longer gates wiring on "was this edge just
/// created" alone. An edge can be written durably while its source is
/// "factorless" (no belief interval), and a LATER re-assertion of the same
/// (source, target, relationship) — `was_created=false` since the edge
/// already exists — must still wake up and wire once the source has since
/// acquired belief (backlog claim 8ef5cf61-7382-43a4-85cb-565d76ba3f06).
/// `auto_wire_edge_if_epistemic` self-gates on "does a BBA already exist for
/// this edge_id", so calling it on every dedup hit is safe/idempotent: an
/// already-wired edge is a no-op re-check (one `SELECT EXISTS`), not a
/// re-wire.
///
/// BBA attribution: the source claim's `agent_id` is used as the BBA's
/// `source_agent_id`, mirroring the legacy semantics ("A's author asserts
/// A SUPPORTS B").
///
/// Every statement runs on `conn`, the CALLER's stamped transaction
/// (`AppState::write_as`, opened by `create_edge` after the edge commits;
/// backlog 8d720490 (5)). On the raw pool, which production builds on the
/// application role, row security admitted public rows only and an unstamped
/// write sees an empty writable set: the author read found no group-private
/// source, and the wiring's `claim_frames` / `mass_functions` / `claims`
/// writes were refused, so an HTTP epistemic edge moved no belief and the
/// failure was only logged. The MCP twin `link_epistemic` already wires on its
/// stamped transaction. The propagation runs under its own savepoint, so a
/// failure there cannot abort the transaction and lose the wire.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
async fn trigger_edge_ds_recomputation(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    was_created: bool,
    edge_id: uuid::Uuid,
    source_claim_id: uuid::Uuid,
    target_claim_id: uuid::Uuid,
    source_type: &str,
    target_type: &str,
    relationship: &str,
) -> Result<(), crate::errors::ApiError> {
    use epigraph_engine::edge_factor::{auto_wire_edge_if_epistemic, EdgeFactorOutcome};
    use sqlx::Acquire as _;

    let source_agent_id: Option<Uuid> = {
        let sql = viewer.splice(
            "SELECT c.agent_id FROM claims c WHERE c.id = $1 /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_scalar(&sql).bind(source_claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_optional(&mut *conn)
            .await
            .map_err(|e| crate::errors::ApiError::DatabaseError {
                message: format!("Failed to fetch source claim agent: {e}"),
            })?
    };
    let Some(agent_id) = source_agent_id else {
        return Ok(()); // source claim doesn't exist or is not visible — skip silently
    };

    let outcome = auto_wire_edge_if_epistemic(
        &mut *conn,
        viewer,
        was_created,
        edge_id,
        source_claim_id,
        source_type,
        target_claim_id,
        target_type,
        relationship,
        agent_id,
    )
    .await;

    // Only propagate when we actually wired a factor — the other outcomes
    // (Vacuous / SourceFactorless / NonEpistemic / already-wired / wrapper-gate
    // skip) leave target belief unchanged so dependents don't need recomputing.
    if !matches!(outcome, Some(EdgeFactorOutcome::Wired)) {
        return Ok(());
    }

    let mut visited = std::collections::HashSet::new();
    visited.insert(target_claim_id);
    let mut sp = conn
        .begin()
        .await
        .map_err(|e| crate::errors::ApiError::DatabaseError {
            message: format!("edge auto-wire: could not open the propagation savepoint: {e}"),
        })?;
    match propagate_to_dependents(&mut sp, viewer, target_claim_id, &mut visited).await {
        Ok(recomputed) => {
            sp.commit()
                .await
                .map_err(|e| crate::errors::ApiError::DatabaseError {
                    message: format!("edge auto-wire: could not release the savepoint: {e}"),
                })?;
            if !recomputed.is_empty() {
                tracing::info!(
                    updated_claim = %target_claim_id,
                    dependents = ?recomputed,
                    "1-hop CDST propagation recomputed {} dependent claims",
                    recomputed.len(),
                );
            }
        }
        Err(e) => {
            sp.rollback()
                .await
                .map_err(|e| crate::errors::ApiError::DatabaseError {
                    message: format!("edge auto-wire: could not roll back the savepoint: {e}"),
                })?;
            tracing::warn!(
                updated_claim = %target_claim_id,
                error = %e,
                "1-hop CDST propagation failed (non-fatal)"
            );
        }
    }
    Ok(())
}

/// Propagate truth_value changes to claims that depend on `updated_claim_id`
/// via reasoning trace inputs. Bounded to 1 hop with cycle detection.
///
/// Finds reasoning traces where `updated_claim_id` appears in the
/// `properties->'inputs'` JSONB array as a Claim input, then recomputes
/// each dependent claim's combined belief using the same DS combination
/// pattern as `trigger_edge_ds_recomputation`.
///
/// # Termination guarantee
/// - `visited` set prevents cycles
/// - No recursion: only direct dependents are recomputed (1 hop)
/// - Chain: edge → recompute → propagate(visited) → STOP
#[cfg(feature = "db")]
async fn propagate_to_dependents(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    updated_claim_id: Uuid,
    visited: &mut std::collections::HashSet<Uuid>,
) -> Result<Vec<Uuid>, crate::errors::ApiError> {
    let updated_id_str = updated_claim_id.to_string();

    // Find claim_ids of reasoning traces that reference updated_claim_id as
    // a Claim input. We check both serialization formats:
    //   - Internally tagged (serde tag="type"): {"type":"claim","id":"<uuid>"}
    //   - Externally tagged (default serde):    {"Claim":{"id":"<uuid>"}}
    let dependent_rows: Vec<(Uuid,)> = sqlx::query_as(
        r#"
        SELECT DISTINCT rt.claim_id
        FROM reasoning_traces rt,
             jsonb_array_elements(rt.properties->'inputs') AS input_elem
        WHERE (
            -- Internally tagged format: {"type":"claim","id":"<uuid>"}
            (input_elem->>'type' = 'claim' AND input_elem->>'id' = $1)
            OR
            -- Externally tagged format: {"Claim":{"id":"<uuid>"}}
            (input_elem->'Claim'->>'id' = $1)
        )
        AND rt.claim_id != $2
        "#,
    )
    .bind(&updated_id_str)
    .bind(updated_claim_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| crate::errors::ApiError::DatabaseError {
        message: format!("Failed to find dependent claims via reasoning traces: {e}"),
    })?;

    let mut recomputed = Vec::new();

    for (dependent_claim_id,) in dependent_rows {
        // Skip if already visited (cycle detection)
        if !visited.insert(dependent_claim_id) {
            tracing::debug!(
                dependent = %dependent_claim_id,
                "Skipping already-visited claim in propagation"
            );
            continue;
        }

        // Recompute this dependent claim's belief using the same DS combination
        // pattern: load all mass functions, combine, compute BetP, update.
        // Under its own savepoint: one dependent's refused or failed write
        // must not abort the transaction the wire and the other dependents
        // are on.
        let mut sp = {
            use sqlx::Acquire as _;
            conn.begin()
                .await
                .map_err(|e| crate::errors::ApiError::DatabaseError {
                    message: format!("Failed to open a dependent's savepoint: {e}"),
                })?
        };
        if let Err(e) = recompute_claim_belief(&mut sp, viewer, dependent_claim_id).await {
            sp.rollback()
                .await
                .map_err(|e| crate::errors::ApiError::DatabaseError {
                    message: format!("Failed to roll back a dependent's savepoint: {e}"),
                })?;
            tracing::warn!(
                dependent = %dependent_claim_id,
                error = %e,
                "Failed to recompute dependent claim belief (non-fatal)"
            );
            continue;
        }
        sp.commit()
            .await
            .map_err(|e| crate::errors::ApiError::DatabaseError {
                message: format!("Failed to release a dependent's savepoint: {e}"),
            })?;

        recomputed.push(dependent_claim_id);
    }

    Ok(recomputed)
}

/// Refresh a single claim's cached belief through the cache-owner rule.
///
/// Used by `propagate_to_dependents` to refresh dependent claims whose
/// reasoning-trace inputs changed. Delegates to the engine's
/// `recompute_claim_cached_belief`, which folds the frame
/// `cache_owner_frame_for_claim` names (discount-by-source_strength →
/// combine_multiple → write Bel/Pl/BetP) and leaves a claim with no owner
/// as it was. It used to fold `binary_truth` unconditionally (backlog
/// d33a5c9f): that wrote a COMPOUND dependent's cache, whose belief is a
/// query over its leaves, from its own `binary_truth` inputs, and re-pointed
/// a cache another frame owns to `binary_truth`.
#[cfg(feature = "db")]
async fn recompute_claim_belief(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
) -> Result<(), crate::errors::ApiError> {
    // On the caller's stamped transaction, as `trigger_edge_ds_recomputation`.
    epigraph_engine::edge_factor::recompute_claim_cached_belief(conn, viewer, claim_id)
        .await
        .map(|recomputed| {
            if recomputed {
                tracing::info!(
                    claim = %claim_id,
                    "Dependent claim recomputed via 1-hop propagation"
                );
            }
        })
        .map_err(|e| crate::errors::ApiError::DatabaseError {
            message: format!("Failed to recompute dependent claim belief: {e}"),
        })
}

// =============================================================================
// REQUEST / RESPONSE TYPES
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct CreateEdgeRequest {
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub source_type: String,
    pub target_type: String,
    pub relationship: String,
    pub properties: Option<serde_json::Value>,
    pub labels: Option<Vec<String>>,
    pub valid_from: Option<chrono::DateTime<chrono::Utc>>,
    pub valid_to: Option<chrono::DateTime<chrono::Utc>>,
    /// When true, the server checks for an existing edge by
    /// `(source_id, target_id, relationship)` and returns the existing edge's
    /// id without inserting a duplicate. Idempotent for drainer / outbox-style
    /// retry use cases. Defaults to false (raw INSERT semantics; per
    /// migration 018 every relationship may multi-emit by default, so
    /// callers needing dedup must opt in via this flag). Exception: symmetric
    /// claim/claim relationships
    /// (`epigraph_core::edge::relationships::is_symmetric_claim_relationship`)
    /// always dedup on the UNORDERED in-force pair, whatever this flag says.
    #[serde(default)]
    pub if_not_exists: bool,
}

#[derive(Debug, Serialize)]
pub struct EdgeResponse {
    pub id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub source_type: String,
    pub target_type: String,
    pub relationship: String,
    pub properties: serde_json::Value,
    pub valid_from: Option<chrono::DateTime<chrono::Utc>>,
    pub valid_to: Option<chrono::DateTime<chrono::Utc>>,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent on a
    /// committed row and on the response to a write.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

/// Response body for `POST /api/v1/edges`: the stored edge plus whether the
/// CALLER owns it.
///
/// `owned_by_caller` is `true` when the edge's owner or co-owner is in the
/// caller's writable set, so the caller may patch, retract or delete it. Under
/// migration 120 (operator decision D8) an edge the caller writes between two
/// public claims is its own; an `if_not_exists` dedup hit on ANOTHER writer's
/// edge returns their edge with `owned_by_caller = false`, and a structural
/// edge (an agent, paper ... endpoint) is administrative.
#[derive(Debug, Serialize)]
pub struct CreateEdgeResponse {
    #[serde(flatten)]
    pub edge: EdgeResponse,
    pub owned_by_caller: bool,
    /// Present only under `EPIGRAPH_CONTRADICT_COMPOUND_GUARD=warn` (the
    /// default) for a `contradicts` / `refutes` edge onto a claim whose text
    /// screens compound and that has no decomposition (backlog 73317662):
    /// `{conjuncts, hint}`. The edge was written exactly as without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_contradiction_risk:
        Option<epigraph_engine::contradiction_guard::PartialContradictionRisk>,
}

/// Request body for `PATCH /api/v1/edges/:id`.
///
/// Both fields are optional but at least one must be provided. `valid_to`
/// sets the edge's lifecycle end time (use this to retire an edge without
/// losing audit history). `properties` shallow-merges into the existing
/// JSONB properties via `||`: existing keys not in the patch are preserved,
/// overlapping keys are overwritten, new keys are added.
#[derive(Debug, Deserialize)]
pub struct PatchEdgeRequest {
    pub valid_to: Option<chrono::DateTime<chrono::Utc>>,
    pub properties: Option<serde_json::Value>,
}

impl PatchEdgeRequest {
    /// Returns true if there is nothing to patch.
    pub fn is_empty(&self) -> bool {
        self.valid_to.is_none() && self.properties.is_none()
    }
}

#[derive(Debug, Deserialize)]
pub struct EdgeQueryParams {
    pub source_id: Option<Uuid>,
    pub target_id: Option<Uuid>,
    pub relationship: Option<String>,
    pub source_type: Option<String>,
    pub target_type: Option<String>,
    /// Optional requester agent ID for partition-aware content filtering
    #[serde(default)]
    pub agent_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct NeighborhoodResponse {
    pub center_id: Uuid,
    pub edges: Vec<EdgeResponse>,
    /// The entities the returned `edges` reach, without the center.
    pub connected_entity_ids: Vec<Uuid>,
    pub depth: u32,
    /// Whether the walk stopped at [`MAX_NEIGHBORHOOD_EDGES`] with more edges
    /// to read within `depth` (backlog 8ec97b71).
    pub truncated: bool,
}

/// The most edges one [`NeighborhoodResponse`] carries.
pub const MAX_NEIGHBORHOOD_EDGES: usize = 500;

// =============================================================================
// HANDLERS
// =============================================================================

/// Create a new edge between two entities
///
/// Protected route — requires Ed25519 signature verification.
///
/// Acts as the token's principal: an endpoint that principal cannot read is
/// answered 404, as if it did not exist, so a service token can get 404 on
/// a claim another caller sees (backlog f0a817fb). See `docs/tenancy.md`,
/// "Same query, different principal".
///
/// Validation:
/// - source_id != target_id when source_type == target_type (no self-loops)
/// - source_type and target_type must be valid entity types
/// - relationship must be from the allowed set; `supersedes`, in any
///   spelling, is refused by name ([`SUPERSEDES_ACT_ONLY`])
/// - `EQUIVALENT_TO`, in every spelling but the evidential lower-case
///   `equivalent_to`, is refused by name with a pointer to `SAME_MEANING_AS`
///   (the belief-neutral identity link) and `equivalent_to` (evidence of
///   equivalence, which gets an `evidential_support` BP factor)
///   (`epigraph_core::edge::relationships::EQUIVALENT_TO_NOT_WRITTEN`, 400)
/// - the document ingest's own provenance (a paper's `asserts` or
///   `authored`, `authored` into a paper, `ingested_claim`,
///   `author_replacement`), in any spelling, is refused by name
///   (`epigraph_db::INGEST_ONLY_REFUSAL`, 400)
/// - a WORKFLOW source, in any case, is refused by name: every edge from a
///   workflow is written only through the workflow tools
///   (`epigraph_db::workflow_source_edge_refusal`, `WSE01`, 403)
/// - a WORKFLOW target takes `claims:write` besides `edges:write` (403)
/// - `OPERATED_BY`, in any spelling, is refused by name: only recording an
///   operator link writes it (`epigraph_db::OPERATED_BY_REFUSAL`, 400)
/// - `AUTHORED`, in any spelling but the lower-case `authored`, is refused by
///   name: only the act that writes or restates a claim writes it
///   (`epigraph_db::AUTHORED_ACT_ONLY_REFUSAL`, AUT01, 400)
/// - `CORROBORATED`, in every spelling, is refused by name: only the act that
///   re-asserts a claim writes it (`epigraph_db::CORROBORATED_ACT_ONLY_REFUSAL`,
///   COR01, 400)
/// - an edge that credits an agent with content, in either direction
///   (`epigraph_db::credited_agent_end`: `asserts` / `authored` /
///   `generated` FROM an agent, in any case, though every spelling of
///   `AUTHORED` but the lower-case one is refused above; `attributed_to` /
///   `authored_by` /
///   `ORIGINATED_BY` / `AMPLIFIED_BY` / `GENERATED_BY` / `interpreted_by`
///   ONTO one) only from that agent or the human operating it through a live
///   binding (403 otherwise)
#[cfg(feature = "db")]
pub async fn create_edge(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(request): Json<CreateEdgeRequest>,
) -> Result<(StatusCode, Json<CreateEdgeResponse>), ApiError> {
    // The scope check is unconditional: `ViewerExtractor` has already refused a
    // request with no `AuthContext`, so there is always one to check (W12b).
    let Some(axum::Extension(ref auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".into(),
        });
    };
    // A link INTO a workflow is read as part of it, so it takes the scope of
    // changing one, as the MCP link tools ask (`require_workflow_edge_scope`).
    let asked: &[&str] = if request.target_type.eq_ignore_ascii_case("workflow") {
        &["edges:write", "claims:write"]
    } else {
        &["edges:write"]
    };
    crate::middleware::scopes::check_scopes(auth, asked)?;
    crate::middleware::provenance::record_write_call(&state, &viewer, auth, "create_edge").await;
    create_edge_core(state, &viewer, auth, request, false).await
}

/// `POST /api/v1/candidates/edges`: a link between two claims, stored for
/// review.
#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageCandidateEdgeRequest {
    pub source_id: Uuid,
    pub target_id: Uuid,
    /// One of `epigraph_engine::candidate_review::STAGEABLE_RELATIONSHIPS`,
    /// in any spelling [`create_edge`] takes.
    pub relationship: String,
    #[serde(default)]
    pub properties: Option<serde_json::Value>,
}

/// A staged edge.
#[cfg(feature = "db")]
#[derive(Debug, Serialize)]
pub struct StageCandidateEdgeResponse {
    #[serde(flatten)]
    pub edge: CreateEdgeResponse,
    /// `candidate`.
    pub candidate_state: &'static str,
}

/// Store a link between two claims for review (migration 417, backlog
/// d24e7189): [`create_edge`]'s write and refusals, except that the edge is a
/// candidate. It moves no belief until a writer of its owning group commits
/// it (`POST /api/v1/candidates/edges/decide`).
///
/// # Errors
/// As [`create_edge`]; 400 for a link that is not stageable
/// (`epigraph_engine::candidate_review::stage_refusal`); 409 when the link
/// already exists or is already waiting for review. A link that was rejected
/// may be staged again. Nothing is written on an error.
#[cfg(feature = "db")]
pub async fn stage_candidate_edge(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    crate::middleware::bearer::RequireScopeEdgesWrite(auth): crate::middleware::bearer::RequireScopeEdgesWrite,
    Json(body): Json<StageCandidateEdgeRequest>,
) -> Result<(StatusCode, Json<StageCandidateEdgeResponse>), ApiError> {
    let canonical = epigraph_core::edge::relationships::canonical_relationship(&body.relationship);
    if let Some(reason) =
        epigraph_engine::candidate_review::stage_refusal(canonical, body.properties.as_ref())
    {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason,
        });
    }
    crate::middleware::provenance::record_write_call(
        &state,
        &viewer,
        &auth,
        "stage_candidate_edge",
    )
    .await;
    let request = CreateEdgeRequest {
        source_id: body.source_id,
        target_id: body.target_id,
        source_type: "claim".to_string(),
        target_type: "claim".to_string(),
        relationship: body.relationship,
        properties: body.properties,
        labels: None,
        valid_from: None,
        valid_to: None,
        if_not_exists: true,
    };
    let (status, Json(edge)) = create_edge_core(state, &viewer, &auth, request, true).await?;
    Ok((
        status,
        Json(StageCandidateEdgeResponse {
            edge,
            candidate_state: "candidate",
        }),
    ))
}

/// The body of [`create_edge`], whose caller has checked the scope.
///
/// A live write of a link that is waiting for a review the caller could give is
/// refused (409) with the candidate's id. A link that waits for somebody else,
/// or was rejected, does not stop it.
///
/// `staged` stores the edge as a candidate: it is refused (409) if the link
/// already exists, and nothing is wired for it. The request must dedup
/// (`if_not_exists`), or that refusal could not see the existing link.
#[cfg(feature = "db")]
async fn create_edge_core(
    state: AppState,
    viewer: &epigraph_db::visibility::Viewer,
    auth: &crate::middleware::bearer::AuthContext,
    mut request: CreateEdgeRequest,
    staged: bool,
) -> Result<(StatusCode, Json<CreateEdgeResponse>), ApiError> {
    // An edge whose SOURCE is a workflow, by name and before anything is
    // read or written (operator ruling 2026-12-07, option a): it is the
    // workflow group's (migration 413) and only the workflow tools, which
    // check the caller's authority over the workflow, write one (`WSE01`, 403).
    if let Some(refusal) = epigraph_db::workflow_source_edge_refusal(&request.source_type) {
        return Err(ApiError::from(refusal));
    }
    if let Some(reason) = request
        .properties
        .as_ref()
        .and_then(epigraph_db::reserved_edge_property_refusal)
    {
        return Err(ApiError::ValidationError {
            field: "properties".to_string(),
            reason: reason.to_string(),
        });
    }

    // ONE transaction stamped with the CALLER's viewer (migration 120, D8):
    // the validation reads, the existence probes and the INSERT. Unstamped, an
    // edge between two public claims landed world-owned (administrative from
    // birth) and, on the application role, every mixed or private edge was
    // refused. Stamped, the edge is the caller's writer group's, and the
    // database decides a mixed or private edge by the caller's writable set
    // (42501 -> 403, nothing written).
    let mut tx = state.write_as(viewer, "create_edge").await?;

    // Validate entity types against the registry cache (single source of truth).
    if !is_valid_entity_type(&state, &mut tx, &request.source_type).await {
        return Err(ApiError::ValidationError {
            field: "source_type".to_string(),
            reason: format!(
                "Invalid source_type '{}'. Valid types: {}",
                request.source_type,
                valid_entity_type_names(&state).join(", ")
            ),
        });
    }
    if !is_valid_entity_type(&state, &mut tx, &request.target_type).await {
        return Err(ApiError::ValidationError {
            field: "target_type".to_string(),
            reason: format!(
                "Invalid target_type '{}'. Valid types: {}",
                request.target_type,
                valid_entity_type_names(&state).join(", ")
            ),
        });
    }

    // Validate relationship. The lineage edge first, by name: it belongs to
    // the supersession act (K12a, ruling R-132), whatever its spelling.
    if is_lineage_relationship(&request.relationship) {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason: SUPERSEDES_ACT_ONLY.to_string(),
        });
    }
    // The document ingest's own provenance, by name and in any spelling: a
    // paper's `asserts` onto a claim, any `authored` edge into a paper, and
    // the ingest record. Readers take these as what an ingest wrote (who the
    // paper's authors are, which document created a claim), so a generic
    // writer never writes them, whoever it is.
    if let Some(reason) = epigraph_db::ingest_only_edge_refusal(
        &request.source_type,
        &request.target_type,
        &request.relationship,
    ) {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason: reason.to_string(),
        });
    }
    // The operator link's own edge, in any spelling: who operates an agent is
    // read from the link record, and a generic OPERATED_BY edge would only be
    // a forgeable copy of it.
    if request
        .relationship
        .eq_ignore_ascii_case(epigraph_db::OPERATED_BY_RELATIONSHIP)
    {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason: epigraph_db::OPERATED_BY_REFUSAL.to_string(),
        });
    }
    // The authorship record, in any spelling but the lower-case `authored`
    // (refused above when it points into a paper): who wrote or restated a
    // claim is written by that act alone, never here, whatever source the
    // body names (backlog 5fb527c4). After the ingest-only check, so an
    // `AUTHORED` edge into or out of a paper keeps that check's refusal.
    if let Some(reason) = epigraph_db::authored_act_only_refusal(&request.relationship) {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason: reason.to_string(),
        });
    }
    // The re-assertion record (ownership spec P4), in EVERY spelling: that an
    // agent said again what a claim says is written by the re-assertion act
    // alone (a dedup hit, a novelty-gate attach, an author's re-submit),
    // never here, whatever the source.
    if let Some(reason) = epigraph_db::corroborated_act_only_refusal(&request.relationship) {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason: reason.to_string(),
        });
    }
    // The legacy spelling of the identity link, by name and with both choices
    // (backlog c64875db): it differed from the evidential `equivalent_to`
    // only by case.
    if epigraph_core::edge::relationships::is_retired_equivalence_spelling(&request.relationship) {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason: epigraph_core::edge::relationships::EQUIVALENT_TO_NOT_WRITTEN.to_string(),
        });
    }
    if !is_valid_relationship(&request.relationship) {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason: format!(
                "Invalid relationship '{}'. Valid types: {}",
                request.relationship,
                VALID_RELATIONSHIPS.join(", ")
            ),
        });
    }
    // Store, dedup, wire, record provenance and emit events under ONE spelling
    // (backlog 3ce5e00c): `SUPPORTS` and `supports` are the same relationship.
    // Done here rather than left to the repository so the default path's
    // synthesized response row and the `edge.added` event say what is stored.
    request.relationship =
        epigraph_core::edge::relationships::canonical_relationship(&request.relationship)
            .to_string();
    // A relation the registry types on write (backlog 0bd0d926) connects only
    // the entity types it names: a `claim -used-> claim` is refused, naming
    // the types `used` takes, rather than stored as a PROV `used` no reader
    // can interpret.
    if let Some(reason) = epigraph_core::relation_registry::write_refusal(
        &request.relationship,
        &request.source_type,
        &request.target_type,
    ) {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason,
        });
    }

    // Validate no self-loops (same ID AND same type)
    if request.source_id == request.target_id && request.source_type == request.target_type {
        return Err(ApiError::ValidationError {
            field: "target_id".to_string(),
            reason: "Self-loops are not allowed (source and target are the same entity)"
                .to_string(),
        });
    }

    // Verify source entity exists (as the caller sees it).
    if !entity_exists(&state, &mut tx, request.source_id, &request.source_type).await? {
        return Err(ApiError::NotFound {
            entity: request.source_type.clone(),
            id: request.source_id.to_string(),
        });
    }
    // Verify target entity exists
    if !entity_exists(&state, &mut tx, request.target_id, &request.target_type).await? {
        return Err(ApiError::NotFound {
            entity: request.target_type.clone(),
            id: request.target_id.to_string(),
        });
    }

    // An edge that credits an agent with content puts words in that agent's
    // mouth, whichever way it points (`agent -asserts-> claim`, or
    // `claim -attributed_to-> agent`), and an agent's edge lands world-owned,
    // so neither the agent nor the writer could take it back. Only the agent
    // itself, or the human operating it through a live binding, may write
    // one: the rule the document ingest applies to its explicit authors
    // (`AgentRepository::speaks_for`). No admin arm.
    if let Some(end) = epigraph_db::credited_agent_end(
        &request.source_type,
        &request.target_type,
        &request.relationship,
    ) {
        let credited = match end {
            epigraph_db::CreditedEnd::Source => request.source_id,
            epigraph_db::CreditedEnd::Target => request.target_id,
        };
        let speaks = match auth.agent_id {
            Some(caller) => epigraph_db::AgentRepository::speaks_for(&mut *tx, caller, &[credited])
                .await?
                .contains_key(&credited),
            None => false,
        };
        if !speaks {
            return Err(ApiError::Forbidden {
                reason: epigraph_db::AGENT_ATTRIBUTION_REFUSAL.to_string(),
            });
        }
    }

    // EPIGRAPH_CONTRADICT_COMPOUND_GUARD (backlog 73317662, the MCP twin's
    // b4c2fc2f): a `contradicts` / `refutes` edge onto a claim whose text
    // asserts several things and that nobody has decomposed would dispute all
    // of them at once. Decided after the existence checks above, on the
    // target text the caller can read on this transaction (no existence
    // oracle), and before any write. `refuse` answers 422 with nothing
    // written; `warn` writes, reports the risk and, once the edge commits,
    // logs the caller.
    let partial_contradiction_risk = if request.target_type == "claim"
        && epigraph_engine::contradiction_guard::is_contradiction(&request.relationship)
    {
        let target = epigraph_db::ClaimRepository::get_by_id(
            &mut *tx,
            viewer,
            epigraph_core::ClaimId::from_uuid(request.target_id),
        )
        .await?;
        match target {
            // Defensive: `entity_exists` just read it on this transaction.
            None => None,
            Some(target) => {
                use epigraph_engine::contradiction_guard::{decide, ContradictionDecision};
                match decide(
                    &mut tx,
                    &request.relationship,
                    request.target_id,
                    &target.content,
                    state.contradict_compound_guard,
                    "create_edge",
                    auth.agent_id,
                )
                .await?
                {
                    ContradictionDecision::Unaffected => None,
                    ContradictionDecision::Warn(risk) => Some(risk),
                    ContradictionDecision::Refuse(risk) => {
                        return Err(ApiError::refused_with(
                            crate::errors::RefusalStatus::UnprocessableEntity,
                            epigraph_engine::contradiction_guard::REFUSAL_CODE,
                            risk.refusal(request.target_id),
                            risk.refusal_data(request.target_id),
                        ));
                    }
                }
            }
        }
    } else {
        None
    };

    // Branch on if_not_exists: drainer / outbox callers opt in to
    // (source_id, target_id, relationship) idempotency; the default path
    // preserves the post-migration-018 multi-emit semantics. Exception:
    // symmetric claim/claim relationships
    // (`epigraph_core::edge::relationships::is_symmetric_claim_relationship`)
    // always dedup on the unordered in-force pair, whatever `if_not_exists`
    // says (the first arm below).
    //
    // For the if_not_exists path, the repo returns `was_created=false` on
    // a dedup hit. We then SKIP all post-create side effects (provenance,
    // DS recomputation, edge.added event) and return the
    // STORED row with a 200 OK so retried drainer batches don't double-fire
    // events or write redundant provenance entries. Mirrors the claims
    // pattern in `routes/claims.rs::create_claim`.
    let refused = |e: epigraph_db::DbError| {
        if crate::errors::db_is_insufficient_privilege(&e) {
            tracing::warn!(
                target: "tenancy.scoped_write",
                handler = "create_edge",
                error = %e,
                "the database refused the edge"
            );
            crate::errors::write_refused("edge")
        } else {
            ApiError::from(e)
        }
    };
    // Symmetric claim/claim relationships (`CONTRADICTS`, `CORROBORATES`) are
    // ONE fact about an unordered pair, so they dedup on that pair in BOTH
    // directions, whatever `if_not_exists` says — the noun-edge case migration
    // 018 leaves to application code, and the same contract as the MCP twin
    // `link_epistemic`. Without it each call order wrote its own in-force row,
    // factor and edge-keyed BBA, double-counting one disagreement. Gated on
    // claim/claim: migration 090's header records that this route admits
    // `CORROBORATES` between other entity types, where nothing establishes
    // symmetry. On a reverse dedup hit `edge_row` is the stored row, whose
    // orientation is the reverse of the request's.
    let symmetric_claim_pair =
        epigraph_core::edge::relationships::is_symmetric_claim_relationship(&request.relationship)
            && request.source_type == "claim"
            && request.target_type == "claim";
    // The answer returns the stored properties, which say when some were not kept.
    epigraph_db::withhold_link_words_conn(
        &mut tx,
        [
            (request.source_id, &request.source_type),
            (request.target_id, &request.target_type),
        ],
        request.properties.as_mut(),
    )
    .await?;
    if staged {
        epigraph_db::CandidateStateRepository::arm_candidate_writes(&mut tx).await?;
    }
    let (edge_row, was_created) = if symmetric_claim_pair {
        EdgeRepository::create_symmetric_if_absent_row_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            request.source_id,
            request.target_id,
            &request.relationship,
            request.properties.clone(),
            request.valid_from,
            request.valid_to,
        )
        .await
        .map_err(refused)?
    } else if request.if_not_exists {
        EdgeRepository::create_if_not_exists_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            request.source_id,
            &request.source_type,
            request.target_id,
            &request.target_type,
            &request.relationship,
            request.properties.clone(),
            request.valid_from,
            request.valid_to,
        )
        .await
        .map_err(refused)?
    } else {
        // This arm repeats a committed link by contract, but a link waiting
        // for review is refused here as in the deduplicating arms.
        if request.source_type == "claim" && request.target_type == "claim" {
            EdgeRepository::refuse_waiting_claim_link_conn(
                &mut tx,
                request.source_id,
                request.target_id,
                &request.relationship,
            )
            .await?;
        }
        let id = EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            request.source_id,
            &request.source_type,
            request.target_id,
            &request.target_type,
            &request.relationship,
            request.properties.clone(),
            request.valid_from,
            request.valid_to,
        )
        .await
        .map_err(refused)?;
        // Synthesize an EdgeRow from the request so the response shape
        // matches the if_not_exists path. The default path always inserts,
        // so the request fields ARE the stored fields (no read-back needed).
        let row = epigraph_db::EdgeRow {
            id,
            source_id: request.source_id,
            source_type: request.source_type.clone(),
            target_id: request.target_id,
            target_type: request.target_type.clone(),
            relationship: request.relationship.clone(),
            properties: request.properties.clone().unwrap_or(serde_json::json!({})),
            valid_from: request.valid_from,
            valid_to: request.valid_to,
        };
        (row, true)
    };

    let edge_id = edge_row.id;
    if staged {
        if !was_created {
            // Dropped, not committed: the existing link is left as it is.
            return Err(ApiError::Conflict {
                reason: format!("this link already exists (edge {edge_id}); nothing was staged"),
            });
        }
        epigraph_db::CandidateStateRepository::disarm_candidate_writes(&mut tx).await?;
    }

    // Migration 120 (D8): a dedup hit on another writer's edge returns THEIR
    // edge, which this caller can neither patch, retract nor delete. Say so.
    let owned_by_caller = EdgeRepository::owned_by_session(&mut *tx, edge_id).await?;

    // The `edge.added` staleness event (Task 0.3 / Phase 0) and the edge's
    // `provenance_log` row, on THIS transaction (backlogs 8fcc36a0, 49efaec1):
    // neither exists for an edge that rolled back, and a refused one cannot
    // abort the edge (SAVEPOINTs inside `WriteRecord`). A dedup hit
    // (`was_created` false) leaves neither. MCP `link_epistemic` records
    // through the same helper.
    let actor = crate::middleware::provenance::write_actor(auth);
    if was_created {
        epigraph_db::WriteRecord::edge_created(&mut tx, &actor, &edge_row).await;
    }

    // COMMIT before the side effects below: each acquires its own connection
    // and could not see an uncommitted edge.
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the edge: {e}"),
    })?;
    // The edge has landed: only now does it count in the guard's journal.
    if let Some(risk) = &partial_contradiction_risk {
        risk.log_accepted("create_edge", auth.agent_id);
    }

    // Build the response from the STORED row. On a dedup hit (was_created=false)
    // the request.properties / valid_from / valid_to may differ from what's in
    // the database; the response must reflect what's actually stored, not the
    // request. The `create_if_not_exists` path now returns the existing row's
    // fields verbatim.
    let response = EdgeResponse {
        id: edge_row.id,
        source_id: edge_row.source_id,
        target_id: edge_row.target_id,
        source_type: edge_row.source_type.clone(),
        target_type: edge_row.target_type.clone(),
        relationship: edge_row.relationship.clone(),
        properties: edge_row.properties,
        valid_from: edge_row.valid_from,
        valid_to: edge_row.valid_to,
        candidate_state: None,
    };
    // A candidate is wired when it is committed.
    if staged {
        return Ok((
            StatusCode::CREATED,
            Json(CreateEdgeResponse {
                edge: response,
                owned_by_caller,
                partial_contradiction_risk,
            }),
        ));
    }

    // Edge-triggered DS recomputation. Deliberately OUTSIDE the `if
    // was_created` block below: an edge can be written durably while its
    // source is "factorless" (no belief interval yet), and a later
    // re-assertion of the SAME edge (a dedup hit, `was_created=false`) must
    // still wake up and wire once the source has since acquired belief
    // (backlog claim 8ef5cf61-7382-43a4-85cb-565d76ba3f06) — otherwise the
    // wake-up is a permanent no-op. `trigger_edge_ds_recomputation` /
    // `auto_wire_edge_if_epistemic` self-gate on "does a BBA already exist
    // for this edge_id", so calling this on every dedup hit is safe: an
    // already-wired edge is a cheap no-op re-check, not a re-wire — drainer
    // retries stay idempotent. The engine self-filters via
    // `RestrictionKind::Neutral` on non-epistemic relationships, so the
    // wrapper handles all 13 epistemic types (supports/corroborates/
    // contradicts/refutes/refines/...) instead of just the 4 evidentials.
    //
    // The wire follows the STORED row, not the request: the BBA is keyed on
    // `edge_id` and encodes "source's interval restricts target", and on a
    // symmetric reverse dedup hit the stored orientation is the opposite of
    // the request's (as `link_epistemic`'s `wire_source` / `wire_target`).
    //
    // On a transaction stamped with the CALLER's viewer (backlog 8d720490
    // (5)), opened after the edge commits so a wiring failure never loses the
    // edge. It used to run on the raw pool, where production's application
    // role admits public rows only and refuses every unstamped write.
    let wired = async {
        let mut wire_tx = state.write_as(viewer, "create_edge_auto_wire").await?;
        trigger_edge_ds_recomputation(
            &mut wire_tx,
            viewer,
            was_created,
            edge_id,
            edge_row.source_id,
            edge_row.target_id,
            &edge_row.source_type,
            &edge_row.target_type,
            &edge_row.relationship,
        )
        .await?;
        wire_tx.commit().await.map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to commit the edge auto-wire: {e}"),
        })
    }
    .await;
    if let Err(e) = wired {
        tracing::warn!(
            edge_id = %edge_id,
            source_id = %request.source_id,
            target_id = %request.target_id,
            relationship = %request.relationship,
            error = %e,
            "Edge-triggered DS recomputation failed; edge created successfully"
        );
    }

    let status = if was_created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(CreateEdgeResponse {
            edge: response,
            owned_by_caller,
            partial_contradiction_risk,
        }),
    ))
}

// =============================================================================
// DELETE EDGE
// =============================================================================

/// The signed-in caller of a handler that changes an existing edge, which must
/// hold `edges:write`.
#[cfg(feature = "db")]
fn require_edges_write(
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
) -> Result<crate::middleware::bearer::AuthContext, ApiError> {
    // `ViewerExtractor` has already refused a request with no `AuthContext`, so
    // there is always one to check (W12b).
    let Some(axum::Extension(auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".into(),
        });
    };
    crate::middleware::scopes::check_scopes(&auth, &["edges:write"])?;
    Ok(auth)
}

/// Closing an edge with a workflow at either end changes what the workflow
/// runs or references, so it takes `claims:write` beside `edges:write`, as MCP
/// `patch_edge` asks (`workflow_authority::require_workflow_edge_scope`).
/// `closes` is whether the request sets `valid_to`; a patch of properties
/// alone asks for nothing more.
///
/// The types are read as `EdgeRepository::end_types_for_change` reads them. When
/// they are not known the edge is closed for a `claims:write` caller only, by
/// the write's own rules; anybody else gets the answer an unknown id gets, named
/// `entity`, before the write.
#[cfg(feature = "db")]
async fn require_workflow_end_scope(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    auth: &crate::middleware::bearer::AuthContext,
    (entity, id): (&str, Uuid),
    closes: bool,
) -> Result<(), ApiError> {
    let ends = EdgeRepository::end_types_for_change(&mut *conn, viewer, id).await?;
    let unknown = ends.is_none();
    let may_be_a_workflows = ends.is_none_or(|(s, t)| s == "workflow" || t == "workflow");
    let asked: &[&str] = if closes && may_be_a_workflows {
        &["claims:write"]
    } else {
        &[]
    };
    crate::middleware::scopes::check_scopes(auth, asked).map_err(|refusal| {
        if unknown {
            ApiError::NotFound {
                entity: entity.to_string(),
                id: id.to_string(),
            }
        } else {
            refusal
        }
    })?;
    Ok(())
}

/// Delete an edge by ID
///
/// DELETE /api/v1/edges/:id
///
/// RETRACTS the edge (`valid_to = now()`; the row survives). Returns 204 No
/// Content on success, 404 when the caller cannot see the edge (or it is
/// already retracted), and 403 `not_owner` when the caller can see it but it is
/// another writer's or an administrative edge (migration 120, D8). A public
/// `executes` edge of a PUBLIC workflow is refused 403 `WEX01` whoever owns it
/// (in `EdgeRepository::retract_by_id`): a public plan's membership changes
/// only through `delete_step`. Any other `executes` edge of a workflow needs a
/// live admin of the WORKFLOW's owner group (403 `WEX02`; 404 when the caller
/// cannot read the workflow).
///
/// Needs `edges:write`, and `claims:write` as well for an edge with a workflow
/// at either end (`require_workflow_end_scope`).
#[cfg(feature = "db")]
pub async fn delete_edge(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let auth = &require_edges_write(auth_ctx)?;
    crate::middleware::provenance::record_write_call(&state, &viewer, auth, "delete_edge").await;

    // Stamped with the CALLER's viewer (migration 120): the edge's owner or
    // co-owner retracts it; anybody else who can read it is refused by name.
    let mut tx = state.write_as(&viewer, "delete_edge").await?;
    require_workflow_end_scope(&mut tx, &viewer, auth, ("Edge", id), true).await?;
    let deleted = match EdgeRepository::retract_by_id(&mut tx, id).await {
        Ok(deleted) => deleted,
        Err(epigraph_db::DbError::WriteRefused { .. }) => {
            return Err(
                match EdgeRepository::refusal_for(&mut *tx, &viewer, id).await? {
                    Some(refusal) => ApiError::edge_not_owned(refusal, id, "delete"),
                    // Nothing this caller reads carries the id: the answer an
                    // unknown one gets.
                    None => ApiError::NotFound {
                        entity: "Edge".to_string(),
                        id: id.to_string(),
                    },
                },
            );
        }
        Err(e) => return Err(e.into()),
    };

    if !deleted {
        return Err(ApiError::NotFound {
            entity: "Edge".to_string(),
            id: id.to_string(),
        });
    }
    // The retraction withdraws the edge: the caller's own edge-keyed BBAs go
    // now and every other writer's are deferred to the maintenance replay
    // (cause `edge_retract`), in this transaction (migration 120, D1).
    EdgeRepository::withdraw_edge_bbas_conn(
        &mut tx,
        id,
        epigraph_db::EdgeWithdrawal::Retracted,
        None,
        epigraph_db::EDGE_RETRACT_DEFERRAL_REASON,
    )
    .await?;
    // The `edge.deleted` staleness event (Task 0.3 / Phase 0) and the
    // retraction's `provenance_log` row, on its own transaction (backlogs
    // 8fcc36a0, 49efaec1), as MCP `delete_edge` records them.
    let actor = crate::middleware::provenance::write_actor(auth);
    epigraph_db::WriteRecord::edge_deleted(&mut tx, &actor, id).await;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the retraction: {e}"),
    })?;

    Ok(StatusCode::NO_CONTENT)
}

/// Delete an edge by ID (placeholder - no database)
#[cfg(not(feature = "db"))]
pub async fn delete_edge(
    State(_state): State<AppState>,
    Path(_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Edge deletion requires database".to_string(),
    })
}

// =============================================================================
// CROSS-TIER HIERARCHICAL EDGE (purpose-built single-edge endpoint)
// =============================================================================

/// Allowed relationship strings for `POST /api/v1/edges/hierarchical`.
///
/// Deliberately tighter than the generic `VALID_RELATIONSHIPS` allow-list: this
/// endpoint exists to wire chapters / sections / paragraphs across ingest
/// boundaries, not to insert arbitrary edge types. New entries here must be
/// claim-claim structural relationships emitted by the hierarchical ingest
/// builder (see `epigraph-ingest/src/document/builder.rs`).
pub const HIERARCHICAL_RELATIONSHIPS: &[&str] =
    &["decomposes_to", "section_follows", "continues_argument"];

fn is_hierarchical_relationship(s: &str) -> bool {
    HIERARCHICAL_RELATIONSHIPS.contains(&s)
}

/// Request body for `POST /api/v1/edges/hierarchical`.
///
/// Both endpoints (`source_claim_id`, `target_claim_id`) are claim UUIDs;
/// `source_type` and `target_type` are implicitly `"claim"` and the caller
/// cannot override them. `properties` is an arbitrary JSON object the
/// caller can attach to the edge (e.g. `{"sibling_order": 2}` for chapter
/// chains). `relationship` must be one of `HIERARCHICAL_RELATIONSHIPS`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LinkHierarchicalRequest {
    pub source_claim_id: Uuid,
    pub target_claim_id: Uuid,
    pub relationship: String,
    #[schema(value_type = Option<serde_json::Value>)]
    pub properties: Option<serde_json::Value>,
}

/// Response body for `POST /api/v1/edges/hierarchical`.
///
/// `created=true` means a new edge row was inserted; `created=false` means
/// `(source, target, relationship)` already existed and the existing edge_id
/// is returned. Both cases return 200 OK so retried per-chapter wire-ups
/// stay idempotent without the caller having to inspect status codes.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LinkHierarchicalResponse {
    pub edge_id: Uuid,
    pub created: bool,
    /// Whether the caller owns the returned edge (see
    /// [`CreateEdgeResponse::owned_by_caller`]).
    pub owned_by_caller: bool,
    /// Said when the link was written without some of its properties, because a
    /// claim at one of its ends is sealed; omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties_withheld: Option<&'static str>,
}

/// Create a cross-tier hierarchical structural edge between two claims.
///
/// `POST /api/v1/edges/hierarchical`
///
/// Purpose-built sibling of the generic `POST /api/v1/edges`: locked down to
/// the three structural edge types emitted by hierarchical ingest
/// (`decomposes_to`, `section_follows`, `continues_argument`), both endpoints
/// must be existing claims, and `(source, target, relationship)` is
/// deduplicated so per-chapter wire-ups can re-run idempotently. Intentionally
/// side-effect-free vs the generic POST: no DS recomputation, no factor
/// inserts, no edge.added event, no provenance — these structural edges carry
/// no evidential semantics and the matching `ingest_document` path treats
/// them the same way.
///
/// Returns 200 OK in both the freshly-inserted and dedup-hit cases so
/// retried wiring calls don't need to distinguish status codes.
#[cfg(feature = "db")]
pub async fn create_hierarchical_edge(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(mut request): Json<LinkHierarchicalRequest>,
) -> Result<(StatusCode, Json<LinkHierarchicalResponse>), ApiError> {
    // The scope check is unconditional: `ViewerExtractor` has already refused a
    // request with no `AuthContext`, so there is always one to check (W12b).
    let Some(axum::Extension(ref auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".into(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["edges:write"])?;
    crate::middleware::provenance::record_write_call(
        &state,
        &viewer,
        auth,
        "create_hierarchical_edge",
    )
    .await;
    // The reserved keys (`epigraph_db::RESERVED_EDGE_PROPERTIES`: the act
    // marker, the dedup identity, the ingest record) are written only by the
    // act or the ingest, as on `POST /api/v1/edges` (backlog 3676c459).
    if let Some(reason) = request
        .properties
        .as_ref()
        .and_then(epigraph_db::reserved_edge_property_refusal)
    {
        return Err(ApiError::ValidationError {
            field: "properties".to_string(),
            reason: reason.to_string(),
        });
    }

    // Tight relationship allow-list — narrower than VALID_RELATIONSHIPS by design.
    if !is_hierarchical_relationship(&request.relationship) {
        return Err(ApiError::ValidationError {
            field: "relationship".to_string(),
            reason: format!(
                "Invalid relationship '{}'. Valid hierarchical types: {}",
                request.relationship,
                HIERARCHICAL_RELATIONSHIPS.join(", ")
            ),
        });
    }

    // No self-loops: source and target are both claims, so equal UUIDs always loop.
    if request.source_claim_id == request.target_claim_id {
        return Err(ApiError::ValidationError {
            field: "target_claim_id".to_string(),
            reason: "Self-loops are not allowed (source and target are the same claim)".to_string(),
        });
    }

    // ONE transaction stamped with the CALLER's viewer (migration 120, D8): the
    // two reads and the write. The edge between two public claims is the
    // caller's writer group's; a mixed or private one is decided by the
    // caller's writable set (42501 -> 403).
    let mut tx = state.write_as(&viewer, "create_hierarchical_edge").await?;

    // Verify both claims exist via the repo layer (no inline SQL — CLAUDE.md
    // requires SQL stays in epigraph-db). Disambiguate which side is missing
    // so callers can fix the right end of the link.
    if epigraph_db::ClaimRepository::get_by_id(
        &mut *tx,
        &viewer,
        epigraph_core::ClaimId::from_uuid(request.source_claim_id),
    )
    .await?
    .is_none()
    {
        return Err(ApiError::NotFound {
            entity: "source_claim".to_string(),
            id: request.source_claim_id.to_string(),
        });
    }
    if epigraph_db::ClaimRepository::get_by_id(
        &mut *tx,
        &viewer,
        epigraph_core::ClaimId::from_uuid(request.target_claim_id),
    )
    .await?
    .is_none()
    {
        return Err(ApiError::NotFound {
            entity: "target_claim".to_string(),
            id: request.target_claim_id.to_string(),
        });
    }

    let withheld = epigraph_db::withhold_link_words_conn(
        &mut tx,
        [
            (request.source_claim_id, "claim"),
            (request.target_claim_id, "claim"),
        ],
        request.properties.as_mut(),
    )
    .await?;

    // Idempotent on (source, target, relationship) so per-chapter wire-ups
    // can re-run safely. source_type / target_type are always "claim" here.
    let (edge_row, was_created) = EdgeRepository::create_if_not_exists_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        request.source_claim_id,
        "claim",
        request.target_claim_id,
        "claim",
        &request.relationship,
        request.properties.clone(),
        None,
        None,
    )
    .await
    .map_err(|e| {
        if crate::errors::db_is_insufficient_privilege(&e) {
            crate::errors::write_refused("edge")
        } else {
            ApiError::from(e)
        }
    })?;
    let owned_by_caller = EdgeRepository::owned_by_session(&mut *tx, edge_row.id).await?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the edge: {e}"),
    })?;

    Ok((
        StatusCode::OK,
        Json(LinkHierarchicalResponse {
            edge_id: edge_row.id,
            created: was_created,
            owned_by_caller,
            properties_withheld: (withheld && was_created)
                .then_some(epigraph_db::PROPERTIES_WITHHELD_NOTICE),
        }),
    ))
}

/// Cross-tier hierarchical edge endpoint (placeholder - no database).
#[cfg(not(feature = "db"))]
pub async fn create_hierarchical_edge(
    State(_state): State<AppState>,
    Json(_request): Json<LinkHierarchicalRequest>,
) -> Result<(StatusCode, Json<LinkHierarchicalResponse>), ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "database".to_string(),
    })
}

// =============================================================================
// PATCH EDGE
// =============================================================================

/// Partial update of an edge's lifecycle fields.
///
/// `PATCH /api/v1/edges/:id`
///
/// Accepts an optional `valid_to` and an optional `properties` JSON object.
/// At least one must be provided (empty body → 400). `properties` is
/// shallow-merged via JSONB `||`: existing keys are preserved unless
/// overwritten by the patch, new keys are added.
///
/// A public `executes` edge of a PUBLIC workflow is refused 403 `WEX01` whoever owns
/// it (in `EdgeRepository::update_valid_to_and_properties`), with nothing
/// written. Any other `executes` edge of a workflow needs a live admin of the
/// WORKFLOW's owner group (403 `WEX02`; 404 when the caller cannot read the
/// workflow).
///
/// Needs `edges:write`, and `claims:write` as well to set `valid_to` on an edge
/// with a workflow at either end (`require_workflow_end_scope`).
///
/// Edges previously had no in-place lifecycle update path — retiring an
/// edge required DELETE + POST, which loses audit. PATCH closes that gap.
#[cfg(feature = "db")]
pub async fn patch_edge(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
    Json(mut request): Json<PatchEdgeRequest>,
) -> Result<Json<EdgeResponse>, ApiError> {
    let auth = &require_edges_write(auth_ctx)?;
    crate::middleware::provenance::record_write_call(&state, &viewer, auth, "patch_edge").await;

    if request.is_empty() {
        return Err(ApiError::ValidationError {
            field: "body".to_string(),
            reason: "PATCH requires at least one of valid_to or properties".to_string(),
        });
    }

    // PATCH body validation: `properties` MUST be a JSON object when present.
    // Postgres `'{"a":1}'::jsonb || '5'::jsonb` silently produces `[{"a":1}, 5]`
    // — the column changes from object to array with no error. The downstream
    // SQL update relies on object-||-object shallow merge semantics; rejecting
    // non-objects up front is the only safe option.
    if let Some(reason) = request
        .properties
        .as_ref()
        .and_then(epigraph_db::reserved_edge_property_refusal)
    {
        return Err(ApiError::ValidationError {
            field: "properties".to_string(),
            reason: reason.to_string(),
        });
    }
    if let Some(ref props) = request.properties {
        if !props.is_object() {
            return Err(ApiError::ValidationError {
                field: "properties".to_string(),
                reason: "properties must be a JSON object".to_string(),
            });
        }
    }

    // Stamped with the CALLER's viewer (migration 120): the edge's owner or
    // co-owner patches it; anybody else who can read it is refused by name.
    // `DbError::NotFound` (an edge the caller cannot see) maps to 404 through
    // the From impl in crates/epigraph-api/src/errors.rs.
    let mut tx = state.write_as(&viewer, "patch_edge").await?;
    let closes = request.valid_to.is_some();
    require_workflow_end_scope(&mut tx, &viewer, auth, ("edge", id), closes).await?;
    // The answer returns the stored properties, which say when some were not kept.
    epigraph_db::withhold_patched_link_words_conn(&mut tx, id, request.properties.as_mut()).await?;
    // Kept for the provenance row: the repo call below consumes the original.
    let patched_properties = request.properties.clone();
    let mut updated = match EdgeRepository::update_valid_to_and_properties(
        &mut tx,
        id,
        request.valid_to,
        request.properties,
    )
    .await
    {
        Ok(updated) => updated,
        Err(epigraph_db::DbError::WriteRefused { .. }) => {
            return Err(
                match EdgeRepository::refusal_for(&mut *tx, &viewer, id).await? {
                    Some(refusal) => ApiError::edge_not_owned(refusal, id, "patch"),
                    // Nothing this caller reads carries the id: the answer an
                    // unknown one gets.
                    None => ApiError::NotFound {
                        entity: "edge".to_string(),
                        id: id.to_string(),
                    },
                },
            );
        }
        Err(e) => return Err(e.into()),
    };
    // The response is a read of the stored row, as `list_edges` is.
    epigraph_db::AgentDisclosureRepository::redact_authored_edges(
        &mut tx,
        std::slice::from_mut(&mut updated),
    )
    .await?;
    // A patch that took the edge out of force withdraws it (migration 120);
    // a future-dated `valid_to` withdraws nothing yet and records nothing.
    if request.valid_to.is_some() {
        EdgeRepository::withdraw_edge_bbas_conn(
            &mut tx,
            id,
            epigraph_db::EdgeWithdrawal::Retracted,
            None,
            epigraph_db::EDGE_RETRACT_DEFERRAL_REASON,
        )
        .await?;
    }
    // `edge.updated` (and `edge.retired` when the patch sets `valid_to`), and
    // the patch's `provenance_log` row, on its own transaction (backlogs
    // 8fcc36a0, 49efaec1), as MCP `patch_edge` records them. The row carries
    // and hashes the DIFF, not the bare edge id, so two different patches of
    // one edge are told apart.
    let actor = crate::middleware::provenance::write_actor(auth);
    epigraph_db::WriteRecord::edge_patched(
        &mut tx,
        &actor,
        &updated,
        request.valid_to,
        patched_properties.as_ref(),
    )
    .await;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the patch: {e}"),
    })?;

    let response = EdgeResponse {
        id: updated.id,
        source_id: updated.source_id,
        target_id: updated.target_id,
        source_type: updated.source_type,
        target_type: updated.target_type,
        relationship: updated.relationship,
        properties: updated.properties,
        valid_from: updated.valid_from,
        valid_to: updated.valid_to,
        candidate_state: None,
    };

    Ok(Json(response))
}

/// PATCH edge stub — non-db builds.
#[cfg(not(feature = "db"))]
pub async fn patch_edge(
    State(_state): State<AppState>,
    Path(_id): Path<Uuid>,
    Json(_request): Json<PatchEdgeRequest>,
) -> Result<Json<EdgeResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Edge patches require database".to_string(),
    })
}

/// Request to relate two claims with a bidirectional semantic link
#[derive(Debug, Deserialize)]
pub struct RelateClaimsRequest {
    pub target_claim_id: Uuid,
    pub properties: Option<serde_json::Value>,
}

/// Relate two claims with bidirectional RELATES_TO edges
///
/// `POST /api/v1/claims/:id/relate`
///
/// Creates two edges: source→target and target→source (undirected semantic link).
#[cfg(feature = "db")]
pub async fn relate_claims(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(source_id): Path<Uuid>,
    Json(mut request): Json<RelateClaimsRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // The scope check is unconditional: `ViewerExtractor` has already refused a
    // request with no `AuthContext`, so there is always one to check (W12b).
    let Some(axum::Extension(ref auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".into(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["edges:write"])?;
    crate::middleware::provenance::record_write_call(&state, &viewer, auth, "relate_claims").await;
    // The reserved keys (`epigraph_db::RESERVED_EDGE_PROPERTIES`: the act
    // marker, the dedup identity, the ingest record) are written only by the
    // act or the ingest, as on `POST /api/v1/edges` (backlog 3676c459).
    if let Some(reason) = request
        .properties
        .as_ref()
        .and_then(epigraph_db::reserved_edge_property_refusal)
    {
        return Err(ApiError::ValidationError {
            field: "properties".to_string(),
            reason: reason.to_string(),
        });
    }

    if source_id == request.target_claim_id {
        return Err(ApiError::ValidationError {
            field: "target_claim_id".to_string(),
            reason: "Cannot relate a claim to itself".to_string(),
        });
    }

    // ONE transaction stamped with the CALLER's viewer (migration 120, D8):
    // both existence reads (through the caller's viewer) and both edges, which
    // commit together or not at all.
    let mut tx = state.write_as(&viewer, "relate_claims").await?;

    // Verify both claims exist, as the caller sees them.
    for (id, which) in [(source_id, "source"), (request.target_claim_id, "target")] {
        if epigraph_db::ClaimRepository::get_by_id(
            &mut *tx,
            &viewer,
            epigraph_core::ClaimId::from_uuid(id),
        )
        .await?
        .is_none()
        {
            tracing::debug!(claim = %id, which, "relate_claims: endpoint not visible");
            return Err(ApiError::NotFound {
                entity: "claim".to_string(),
                id: id.to_string(),
            });
        }
    }

    let refused = |e: epigraph_db::DbError| {
        if crate::errors::db_is_insufficient_privilege(&e) {
            crate::errors::write_refused("edge")
        } else {
            ApiError::from(e)
        }
    };
    let withheld = epigraph_db::withhold_link_words_conn(
        &mut tx,
        [(source_id, "claim"), (request.target_claim_id, "claim")],
        request.properties.as_mut(),
    )
    .await?;
    let relation_properties = request.properties.clone().unwrap_or(serde_json::json!({}));
    // Create bidirectional edges
    let edge1 = EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        source_id,
        "claim",
        request.target_claim_id,
        "claim",
        "RELATES_TO",
        request.properties.clone(),
        None,
        None,
    )
    .await
    .map_err(refused)?;

    let edge2 = EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        request.target_claim_id,
        "claim",
        source_id,
        "claim",
        "RELATES_TO",
        request.properties,
        None,
        None,
    )
    .await
    .map_err(refused)?;
    // Each edge announces itself and leaves its `provenance_log` row as one
    // created by `POST /api/v1/edges` does, on this transaction (backlog
    // 49efaec1).
    let actor = crate::middleware::provenance::write_actor(auth);
    for (id, source_id, target_id) in [
        (edge1, source_id, request.target_claim_id),
        (edge2, request.target_claim_id, source_id),
    ] {
        let edge = epigraph_db::EdgeRow {
            id,
            source_id,
            source_type: "claim".to_string(),
            target_id,
            target_type: "claim".to_string(),
            relationship: "RELATES_TO".to_string(),
            properties: relation_properties.clone(),
            valid_from: None,
            valid_to: None,
        };
        epigraph_db::WriteRecord::edge_created(&mut tx, &actor, &edge).await;
    }
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the relation: {e}"),
    })?;

    let mut answer = serde_json::json!({
        "source_claim_id": source_id,
        "target_claim_id": request.target_claim_id,
        "edge_ids": [edge1, edge2],
    });
    if withheld {
        answer[epigraph_db::PROPERTIES_WITHHELD_KEY] =
            epigraph_db::PROPERTIES_WITHHELD_NOTICE.into();
    }
    Ok((StatusCode::CREATED, Json(answer)))
}

#[cfg(not(feature = "db"))]
pub async fn relate_claims(
    Path(_source_id): Path<Uuid>,
    Json(_request): Json<RelateClaimsRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Claim relations require database".to_string(),
    })
}

/// Check whether an entity with the given ID exists in its backing table,
/// resolved through the `entity_types` registry cache.
///
/// Hot path: 0 queries for unknown / table-less (`node`) / absent-optional
/// types; exactly 1 `EXISTS` query otherwise. No per-call `to_regclass` and no
/// per-call registry SELECT — `table_present` is folded into the cache at load.
///
/// Read-through-on-miss: a type not in the local cache is re-fetched from the
/// registry (under a write lock, double-checked) and inserted, so a type
/// registered on replica A resolves on replica B without a restart. A confirmed
/// miss is negative-cached only implicitly (it returns `Ok(false)` and the
/// upstream validity gate rejects unknown types anyway).
///
/// `conn` is `create_edge`'s viewer-stamped write transaction (migration 120),
/// so the existence probe is the caller's own READ: an endpoint row the caller
/// cannot see answers "does not exist". The probe runs under a SAVEPOINT,
/// because an optional table's query error is swallowed (`Ok(false)`) and an
/// unsavepointed failure would abort the enclosing transaction.
#[cfg(feature = "db")]
async fn entity_exists(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    entity_type: &str,
) -> Result<bool, ApiError> {
    use sqlx::Acquire as _;
    // 1. Cache lookup (sync read).
    let mut entry = state
        .entity_type_cache
        .read()
        .ok()
        .and_then(|cache| cache.get(entity_type).cloned());

    // 1b. Read-through-on-miss: re-fetch from the registry and populate. A
    // failure here is returned, so the transaction it aborts is dropped anyway.
    if entry.is_none() {
        match epigraph_db::EntityTypeRepository::get_by_name_conn(&mut *conn, entity_type).await {
            Ok(Some((name, fetched))) => {
                if let Ok(mut cache) = state.entity_type_cache.write() {
                    // Double-check: another writer may have inserted meanwhile.
                    let e = cache.entry(name).or_insert(fetched);
                    entry = Some(e.clone());
                }
            }
            Ok(None) => return Ok(false), // genuinely unregistered
            Err(e) => {
                return Err(ApiError::InternalError {
                    message: format!("entity_types registry lookup failed: {e}"),
                });
            }
        }
    }

    let Some(entry) = entry else {
        return Ok(false); // unknown; validation rejects upstream
    };

    // 2. Table-less type (e.g. `node`) — never existence-checked here.
    let Some(table) = entry.table.as_deref() else {
        return Ok(false);
    };

    // 3. Defense-in-depth: re-apply the identifier guard before any interpolation.
    if !is_pg_ident(&entry.schema) || !is_pg_ident(table) || !is_pg_ident(&entry.id_column) {
        tracing::error!(
            entity_type = %entity_type,
            schema = %entry.schema,
            table = %table,
            id_column = %entry.id_column,
            "entity_types registry entry has a non-identifier field — refusing to build SQL"
        );
        return Ok(false);
    }

    // 3b. Defense-in-depth authorization: a NON-core registered entry must
    // never resolve against a sensitive/denylisted table or a non-public
    // schema, even if it slipped past registration (e.g. a doctored cache
    // entry or a row inserted before this guard existed). Core entries are
    // migration-seeded and trusted — `agent -> agents` etc. must still resolve
    // — so the denylist is gated on `!entry.is_core`.
    if !entry.is_core && !is_registrable_target(&entry.schema, table) {
        tracing::error!(
            entity_type = %entity_type,
            schema = %entry.schema,
            table = %table,
            "non-core entity_types entry targets a denylisted/non-public table — refusing existence check"
        );
        return Ok(false);
    }

    // 4. Absent backing table (folded at load, not probed per call).
    if !entry.table_present {
        return if entry.is_optional {
            Ok(false) // foreign/absent-tolerant -> does not exist
        } else {
            Err(ApiError::InternalError {
                message: format!(
                    "Owned entity-type '{entity_type}' backing table {}.{} is absent",
                    entry.schema, table
                ),
            })
        };
    }

    // 5. Exactly one EXISTS query. Identifiers are double-quoted (validated
    // above); the uuid is ALWAYS a bound $1 param, never interpolated.
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM \"{}\".\"{}\" WHERE \"{}\" = $1)",
        entry.schema, table, entry.id_column
    );
    let mut sp = conn.begin().await.map_err(|e| ApiError::InternalError {
        message: format!("entity existence check: could not open a savepoint: {e}"),
    })?;
    let probed = sqlx::query_scalar::<_, bool>(&sql)
        .bind(id)
        .fetch_one(&mut *sp)
        .await;
    let released = if probed.is_ok() {
        sp.commit().await
    } else {
        sp.rollback().await
    };
    released.map_err(|e| ApiError::InternalError {
        message: format!("entity existence check: the savepoint did not close: {e}"),
    })?;
    match probed {
        Ok(exists) => Ok(exists),
        Err(e) => {
            if entry.is_optional {
                // Optional/foreign table query error -> treat as "does not exist".
                tracing::warn!(
                    entity_type = %entity_type,
                    error = %e,
                    "EXISTS check on optional entity table failed; treating as absent"
                );
                Ok(false)
            } else {
                // Never surface the raw Postgres error to the client: for a
                // non-optional type whose table is present but (e.g.) id_column
                // is wrong, the raw text ("column ... does not exist") is a
                // schema-disclosure / column-enumeration oracle. Log the detail
                // server-side; return a generic message.
                tracing::error!(
                    entity_type = %entity_type,
                    schema = %entry.schema,
                    table = %table,
                    id_column = %entry.id_column,
                    error = %e,
                    "entity existence EXISTS query failed on an owned type"
                );
                Err(ApiError::InternalError {
                    message: "entity existence check failed".to_string(),
                })
            }
        }
    }
}

/// Query edges by source, target, or relationship
///
/// Requires a Bearer token: an edge list is claim-derived structure, and PR-03
/// moved this registration into the `protected` router.
///
/// At least one filter parameter must be provided.
#[cfg(feature = "db")]
pub async fn list_edges(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<EdgeQueryParams>,
) -> Result<Json<Vec<EdgeResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_edges",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // AND-compose every non-null filter at the SQL layer so drainer
    // GET-then-POST guards work. Replaces the legacy first-non-null
    // cascade. Per #65: source_type defaults to None (not "claim") so
    // callers querying non-claim sources don't get silently filtered.
    let mut rows = EdgeRepository::list_filtered(
        &mut read,
        &viewer,
        params.source_id,
        params.target_id,
        params.relationship.as_deref(),
        params.source_type.as_deref(),
        params.target_type.as_deref(),
        1000,
    )
    .await?;
    // An explicit `authored` edge carries the extraction's spelling of its
    // agent's name: withheld from every non-privileged caller, whoever the
    // agent is, so the edge never tells an unnamed person from a nameless
    // agent (on this stamped connection; spec 7 rows E2 / E3, review 2).
    epigraph_db::AgentDisclosureRepository::redact_authored_edges(&mut read, &mut rows).await?;

    // No endpoint re-check here: `list_filtered` returns an edge only when the
    // viewer can read the edge and both of its ends.
    let edge_ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let uncommitted = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut read,
        &viewer,
        &[],
        &edge_ids,
    )
    .await?;
    let edges: Vec<EdgeResponse> = rows
        .into_iter()
        .map(|row| EdgeResponse {
            id: row.id,
            source_id: row.source_id,
            target_id: row.target_id,
            source_type: row.source_type,
            target_type: row.target_type,
            relationship: row.relationship,
            properties: row.properties,
            valid_from: row.valid_from,
            valid_to: row.valid_to,
            candidate_state: uncommitted.state_of(row.id),
        })
        .collect();

    Ok(Json(edges))
}

/// One edge by id, retired or in force: a row of `GET /api/v1/edges`.
///
/// `GET /api/v1/edges/:id`
///
/// # Errors
/// 404 when no edge has this id or the caller cannot read it, the same answer
/// for both.
#[cfg(feature = "db")]
pub async fn get_edge(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(edge_id): Path<Uuid>,
) -> Result<Json<EdgeResponse>, ApiError> {
    let mut read = crate::routes::open_scoped_read(&state, &viewer, "get_edge").await?;
    let mut row: Vec<_> = EdgeRepository::get_visible(&mut read, &viewer, edge_id)
        .await?
        .into_iter()
        .collect();
    // As in `list_edges`: an `authored` edge's spelling of its agent's name.
    epigraph_db::AgentDisclosureRepository::redact_authored_edges(&mut read, &mut row).await?;
    let uncommitted = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut read,
        &viewer,
        &[],
        &[edge_id],
    )
    .await?;
    crate::routes::finish_scoped_read(read, "get_edge").await?;
    let row = row.pop().ok_or_else(|| ApiError::NotFound {
        entity: "edge".to_string(),
        id: edge_id.to_string(),
    })?;
    Ok(Json(EdgeResponse {
        id: row.id,
        source_id: row.source_id,
        target_id: row.target_id,
        source_type: row.source_type,
        target_type: row.target_type,
        relationship: row.relationship,
        properties: row.properties,
        valid_from: row.valid_from,
        valid_to: row.valid_to,
        candidate_state: uncommitted.state_of(row.id),
    }))
}

/// Get the 2-hop neighborhood around a claim
///
/// Returns all edges where the claim is either source or target (1-hop),
/// plus edges connected to those neighbors (2-hop).
///
/// Only edges in force are returned and walked, as MCP `get_neighborhood`
/// does; `include_retired=true` adds the retired ones (`valid_to` in the
/// past). A retired edge then neither crowds a live one out of the cap nor
/// leads the walk to a node that nothing in force connects.
///
/// Requires a Bearer token (PR-03: registered on the `protected` router).
#[cfg(feature = "db")]
pub async fn claim_neighborhood(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(params): Query<NeighborhoodParams>,
) -> Result<Json<NeighborhoodResponse>, ApiError> {
    // One stamped connection for the whole traversal, reborrowed per hop. The
    // frontier expansion below issues O(frontier) statements, so a by-value
    // executor would be moved on the first one; and a neighborhood assembled
    // from N checkouts is assembled under N independent tenancy stamps, so a hop
    // could be filtered against a different `epigraph.group_ids` than the hop
    // that reached it. One connection makes that one stamp. It does NOT make the
    // traversal a single snapshot — `ScopedRead` is a bare connection under
    // `SessionGucMode::Session` and READ COMMITTED under `Transaction` — and no
    // claim here rests on one.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "claim_neighborhood",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let max_depth = params.depth.unwrap_or(2).min(3); // Cap at 3 hops

    // Judged on the database clock, once for the whole walk.
    let in_force_at = if params.include_retired.unwrap_or(false) {
        None
    } else {
        Some(EdgeRepository::db_now(&mut *read).await?)
    };

    // Breadth-first, both directions, one hop per pass (the first always runs).
    // Each read asks SQL for one row more than the answer may hold and the walk
    // stops at the first edge past the cap, so neither a hub nor a wide
    // frontier is loaded whole (backlog 8ec97b71). A page of cap + 1 distinct
    // edges always holds one this answer has no room for, so a cut read is
    // never missed by `truncated`.
    let mut unique: Vec<epigraph_db::EdgeRow> = Vec::new();
    let mut seen_edge_ids: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut visited_ids: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    visited_ids.insert(claim_id);
    let mut frontier = vec![claim_id];
    let mut truncated = false;
    'walk: for _hop in 0..max_depth.max(1) {
        let mut next_frontier = Vec::new();
        for &node_id in &frontier {
            for end in [EdgeEnd::Source, EdgeEnd::Target] {
                let of = IncidentEdges {
                    node_id,
                    node_type: "claim",
                    end,
                    relationship: None,
                };
                let page = EdgeRepository::incident_page(
                    &mut read,
                    &viewer,
                    &of,
                    in_force_at,
                    MAX_NEIGHBORHOOD_EDGES as i64 + 1,
                )
                .await?;
                for edge in page {
                    if !seen_edge_ids.insert(edge.id) {
                        continue;
                    }
                    if unique.len() == MAX_NEIGHBORHOOD_EDGES {
                        truncated = true;
                        break 'walk;
                    }
                    let neighbor_id = if edge.source_id == node_id {
                        edge.target_id
                    } else {
                        edge.source_id
                    };
                    if visited_ids.insert(neighbor_id) {
                        next_frontier.push(neighbor_id);
                    }
                    unique.push(edge);
                }
            }
        }
        frontier = next_frontier;
    }
    if truncated {
        tracing::warn!(
            claim_id = %claim_id,
            "Neighborhood truncated to {} edges", MAX_NEIGHBORHOOD_EDGES
        );
    }

    // As in `list_edges`: no `authored` edge keeps a spelling of a name.
    epigraph_db::AgentDisclosureRepository::redact_authored_edges(&mut read, &mut unique).await?;

    // `incident_page` returns an edge only when the viewer can read the edge
    // and both of its ends, so an edge onto an unreadable node never entered
    // `unique` and there is no second population to subtract.
    let edge_ids: Vec<Uuid> = unique.iter().map(|row| row.id).collect();
    let uncommitted = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut read,
        &viewer,
        &[],
        &edge_ids,
    )
    .await?;
    let unique_edges: Vec<EdgeResponse> = unique
        .into_iter()
        .map(|row| EdgeResponse {
            id: row.id,
            source_id: row.source_id,
            target_id: row.target_id,
            source_type: row.source_type,
            target_type: row.target_type,
            relationship: row.relationship,
            properties: row.properties,
            valid_from: row.valid_from,
            valid_to: row.valid_to,
            candidate_state: uncommitted.state_of(row.id),
        })
        .collect();

    // Connected entity IDs (excluding the center)
    let connected: Vec<Uuid> = visited_ids
        .into_iter()
        .filter(|&id| id != claim_id)
        .collect();

    Ok(Json(NeighborhoodResponse {
        center_id: claim_id,
        edges: unique_edges,
        connected_entity_ids: connected,
        depth: max_depth,
        truncated,
    }))
}

#[derive(Debug, Deserialize)]
pub struct NeighborhoodParams {
    pub depth: Option<u32>,
    /// Also return edges that are no longer in force. Default false.
    #[serde(default)]
    pub include_retired: Option<bool>,
    /// Optional requester agent ID for partition-aware content filtering
    #[serde(default)]
    pub agent_id: Option<Uuid>,
}

/// Query params for graph_full and graph_edges
#[derive(Debug, Deserialize)]
pub struct GraphAccessParams {
    /// Optional requester agent ID for partition-aware content filtering
    #[serde(default)]
    pub agent_id: Option<Uuid>,
}

/// Query params for get_evidence
#[derive(Debug, Deserialize)]
pub struct EvidenceAccessParams {
    /// Optional requester agent ID for partition-aware content filtering
    #[serde(default)]
    pub agent_id: Option<Uuid>,
}

// =============================================================================
// GRAPH EDGES (UI-friendly format)
// =============================================================================

/// Response type matching the UI's SemanticEdge interface
#[derive(Debug, Serialize)]
pub struct SemanticEdgeResponse {
    pub id: Uuid,
    pub source_claim_id: Uuid,
    pub target_claim_id: Uuid,
    pub edge_type: String,
    pub strength: f64,
    pub method: String,
    pub created_at: String,
}

/// Response for the graph edges endpoint
#[derive(Debug, Serialize)]
pub struct GraphEdgesResponse {
    pub edges: Vec<SemanticEdgeResponse>,
    pub total: usize,
}

/// List all claim-to-claim edges in the SemanticEdge format expected by the UI
///
/// GET /api/v1/graph/edges
///
/// Returns edges between claims with `edge_type`, `strength`, and `method`
/// fields extracted from the edge properties JSONB.
#[cfg(feature = "db")]
pub async fn graph_edges(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(_params): Query<GraphAccessParams>,
) -> Result<Json<GraphEdgesResponse>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "graph_edges",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let rows = EdgeRepository::list_all(&mut read, &viewer, 5000).await?;

    // Filter to claim-to-claim edges. `list_all` is spliced with `&viewer`, so
    // the endpoint-visibility half of this loop is now the database's job.
    let filtered: Vec<_> = rows
        .into_iter()
        .filter(|r| r.source_type == "claim" && r.target_type == "claim")
        .collect();

    let edges: Vec<SemanticEdgeResponse> = filtered
        .into_iter()
        .map(|r| {
            let strength = r
                .properties
                .get("strength")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.5);
            let method = r
                .properties
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            // Map DB relationship names to UI edge_type names
            let edge_type = match r.relationship.as_str() {
                "supports" => "supports",
                "refutes" => "refutes",
                "elaborates" => "elaborates",
                "challenges" => "challenges",
                other => other,
            }
            .to_string();

            SemanticEdgeResponse {
                id: r.id,
                source_claim_id: r.source_id,
                target_claim_id: r.target_id,
                edge_type,
                strength,
                method,
                created_at: String::new(), // DB doesn't return created_at in EdgeRow
            }
        })
        .collect();

    let total = edges.len();
    Ok(Json(GraphEdgesResponse { edges, total }))
}

#[cfg(not(feature = "db"))]
pub async fn graph_edges(
    Query(_params): Query<GraphAccessParams>,
) -> Result<Json<GraphEdgesResponse>, ApiError> {
    Ok(Json(GraphEdgesResponse {
        edges: vec![],
        total: 0,
    }))
}

// =============================================================================
// FULL GRAPH (multi-entity: claims + agents + evidence + traces + all edges)
// =============================================================================

/// A node in the full knowledge graph (any entity type)
#[derive(Debug, Serialize)]
pub struct FullGraphNode {
    pub id: Uuid,
    pub entity_type: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truth_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methodology: Option<String>,
    // DS belief fields (claim-specific)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plausibility: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pignistic_prob: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mass_on_missing: Option<f64>,
}

/// An edge in the full knowledge graph
#[derive(Debug, Serialize)]
pub struct FullGraphEdge {
    pub id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub source_type: String,
    pub target_type: String,
    pub relationship: String,
    pub strength: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prov_type: Option<String>,
}

/// Response for GET /api/v1/graph/full
#[derive(Debug, Serialize)]
pub struct FullGraphResponse {
    pub nodes: Vec<FullGraphNode>,
    pub edges: Vec<FullGraphEdge>,
    pub total_nodes: usize,
    pub total_edges: usize,
}

/// Return the full knowledge graph: all entity types + all edges.
///
/// `GET /api/v1/graph/full`
///
/// Fetches all edges (capped at 2000), collects unique entity IDs by type,
/// batch-fetches each entity type, and assembles a unified graph response.
#[cfg(feature = "db")]
pub async fn graph_full(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(_params): Query<GraphAccessParams>,
) -> Result<Json<FullGraphResponse>, ApiError> {
    // The edge scan and the five node/edge projections inside `load_subgraph_conn`
    // all run on this one stamped connection. That matters more here than
    // anywhere else in the shard: `load_subgraph_conn` narrows its final edge
    // fetch to the ids that SURVIVED its node projections, and that
    // node-set-to-edge-set consistency argument only holds if both halves saw
    // the same GROUP SET. Not the same snapshot: a `ScopedRead` is a bare
    // connection under `SessionGucMode::Session` and a READ COMMITTED transaction
    // under `Transaction`, so a concurrent writer can still move either half.
    // What the shared connection guarantees is that both halves were filtered
    // against one `epigraph.group_ids` / `principal_id` stamp, which is the half
    // of the argument that is a tenancy property.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "graph_full",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // 1. Fetch all edges (capped)
    let edge_rows = EdgeRepository::list_all(&mut read, &viewer, 2000).await?;

    // 2. Collect unique entity IDs by type
    let mut claim_ids = std::collections::HashSet::new();
    let mut agent_ids = std::collections::HashSet::new();
    let mut evidence_ids = std::collections::HashSet::new();
    let mut trace_ids = std::collections::HashSet::new();
    let mut activity_ids = std::collections::HashSet::new();

    for edge in &edge_rows {
        match edge.source_type.as_str() {
            "claim" => {
                claim_ids.insert(edge.source_id);
            }
            "agent" => {
                agent_ids.insert(edge.source_id);
            }
            "evidence" => {
                evidence_ids.insert(edge.source_id);
            }
            "trace" => {
                trace_ids.insert(edge.source_id);
            }
            "activity" => {
                activity_ids.insert(edge.source_id);
            }
            _ => {
                tracing::warn!(source_type = %edge.source_type, edge_id = %edge.id, "Unknown source_type in full-graph query — node skipped");
            }
        }
        match edge.target_type.as_str() {
            "claim" => {
                claim_ids.insert(edge.target_id);
            }
            "agent" => {
                agent_ids.insert(edge.target_id);
            }
            "evidence" => {
                evidence_ids.insert(edge.target_id);
            }
            "trace" => {
                trace_ids.insert(edge.target_id);
            }
            "activity" => {
                activity_ids.insert(edge.target_id);
            }
            _ => {
                tracing::warn!(target_type = %edge.target_type, edge_id = %edge.id, "Unknown target_type in full-graph query — node skipped");
            }
        }
    }

    let mut node_ids = Vec::new();
    node_ids.extend(claim_ids);
    node_ids.extend(agent_ids);
    node_ids.extend(evidence_ids);
    node_ids.extend(trace_ids);
    node_ids.extend(activity_ids);

    if node_ids.is_empty() {
        return Ok(Json(FullGraphResponse {
            nodes: vec![],
            edges: vec![],
            total_nodes: 0,
            total_edges: 0,
        }));
    }

    // No label-blanking pass: `load_subgraph_conn` is spliced with `&viewer`, so
    // an unreadable claim is not among `resp.nodes` to be relabelled.
    //
    // The `_conn` spelling, not the `&PgPool` wrapper: the wrapper acquires off
    // `AppState.db_pool` and would put these five statements back on an
    // unstamped connection. `graph_query.rs`'s two call sites still use the
    // wrapper and are still counted unconverted.
    let resp = super::graph_query_utils::load_subgraph_conn(&mut read, &viewer, node_ids).await?;
    Ok(resp)
}

#[cfg(not(feature = "db"))]
pub async fn graph_full(
    Query(_params): Query<GraphAccessParams>,
) -> Result<Json<FullGraphResponse>, ApiError> {
    Ok(Json(FullGraphResponse {
        nodes: vec![],
        edges: vec![],
        total_nodes: 0,
        total_edges: 0,
    }))
}

// =============================================================================
// SINGLE EVIDENCE DETAIL
// =============================================================================

/// Detailed evidence response with flattened figure/literature fields
#[derive(Debug, Serialize)]
pub struct EvidenceDetailResponse {
    pub id: Uuid,
    pub claim_id: Option<Uuid>,
    /// The agent that signed the evidence when it was stored (its own
    /// record, `evidence.signer_id`); `null` for unsigned evidence. Never
    /// read from an `agent -> evidence` edge, which any caller can post.
    pub agent_id: Option<Uuid>,
    pub evidence_type: String,
    pub content: Option<String>,
    pub content_hash: String,
    pub source_url: Option<String>,
    // Figure-specific
    #[serde(skip_serializing_if = "Option::is_none")]
    pub figure_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<i64>,
    // Literature-specific
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extraction_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_range: Option<String>,
    pub created_at: String,
}

// Row types for evidence and provenance queries
#[cfg(feature = "db")]
#[derive(sqlx::FromRow)]
struct ClaimProvRow {
    id: Uuid,
    content: String,
    trace_id: Option<Uuid>,
}
#[cfg(feature = "db")]
#[derive(sqlx::FromRow)]
struct EvidenceProvRow {
    id: Uuid,
    source_url: Option<String>,
    properties: serde_json::Value,
}

/// Get a single evidence item by ID with all details flattened
///
/// `GET /api/v1/evidence/:id`
#[cfg(feature = "db")]
pub async fn get_evidence(
    State(state): State<AppState>,
    Path(evidence_id): Path<Uuid>,
    Query(_params): Query<EvidenceAccessParams>,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
) -> Result<Json<EvidenceDetailResponse>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_evidence",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Was an inline, viewer-less `SELECT … FROM evidence WHERE id = $1` whose
    // only control was a post-fetch `check_content_access` on the linked claim,
    // blanking `raw_content`/`caption`/`source_url` in place. PR-14 deletes that
    // pass, so the read itself must filter: a row this viewer cannot see is
    // `None`, which is the SAME value a missing row produces, and both render
    // as the identical 404 below (§8.5).
    let row = epigraph_db::EvidenceRepository::detail_by_id(&mut *read, &viewer, evidence_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("DB error: {e}"),
        })?
        .ok_or(ApiError::NotFound {
            entity: "evidence".to_string(),
            id: evidence_id.to_string(),
        })?;

    let props = &row.properties;

    // The claim is the one a stored edge links this evidence to, in either
    // direction (`EvidenceRepository::linked_claim_id`). The AGENT is the
    // row's own record (its signer, stored with its signature by the writer),
    // never the source of an `agent -> evidence` edge: any edges:write caller
    // may post `supports` / `derived_from` / `uses_evidence` / `relates_to`
    // from any agent onto any evidence (none credits the agent), so an edge
    // would let a stranger name a person as the evidence's agent.
    let claim_id =
        epigraph_db::EvidenceRepository::linked_claim_id(&mut *read, &viewer, evidence_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("DB error: {e}"),
            })?;

    let ev_type = props
        .get("evidence_type")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    // No blanking branch. Reaching this line means `detail_by_id` returned the
    // row, which means the viewer may read it; `raw_content`, `source_url` and
    // `caption` are therefore returned whole. The previous revision fetched the
    // row unconditionally and then decided per-field whether to null it out —
    // a decision that could only ever be made AFTER the secret was already in
    // memory, and that had to be repeated correctly at each field.
    let content = row.raw_content.clone();
    let source_url = row.source_url;
    let caption = props
        .get("caption")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let response = EvidenceDetailResponse {
        id: row.id,
        claim_id,
        agent_id: row.signer_id,
        evidence_type: ev_type,
        content,
        content_hash: hex::encode(&row.content_hash),
        source_url,
        figure_id: props
            .get("figure_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        caption,
        mime_type: props
            .get("mime_type")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        page: props.get("page").and_then(|v| v.as_i64()),
        doi: props
            .get("doi")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        extraction_target: props
            .get("extraction_target")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        page_range: props
            .get("page_range")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        created_at: row.created_at.to_rfc3339(),
    };

    Ok(Json(response))
}

#[cfg(not(feature = "db"))]
pub async fn get_evidence(
    State(_state): State<AppState>,
    Path(_id): Path<Uuid>,
    Query(_params): Query<EvidenceAccessParams>,
) -> Result<Json<EvidenceDetailResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "database".to_string(),
    })
}

// =============================================================================
// PROVENANCE TRACING
// =============================================================================

/// A step in a provenance chain
#[derive(Debug, Clone, Serialize)]
pub struct ProvenanceStep {
    pub id: Uuid,
    pub entity_type: String,
    pub label: String,
}

/// A single provenance chain from claim to source
#[derive(Debug, Serialize)]
pub struct ProvenanceChain {
    pub path: Vec<ProvenanceStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_doi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
}

/// Provenance response for a claim
#[derive(Debug, Serialize)]
pub struct ProvenanceResponse {
    pub claim_id: Uuid,
    pub chains: Vec<ProvenanceChain>,
}

/// Trace provenance from a claim back to source papers/DOIs.
///
/// `GET /api/v1/claims/:id/provenance`
///
/// Follows: Claim -> trace_id -> ReasoningTrace -> evidence inputs -> DOI/source_url
#[cfg(feature = "db")]
pub async fn claim_provenance(
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(_params): Query<EvidenceAccessParams>,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
) -> Result<Json<ProvenanceResponse>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "claim_provenance",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // 1. Fetch the claim THROUGH the viewer.
    //
    // Was an inline, viewer-less `SELECT id, content, trace_id FROM claims
    // WHERE id = $1` followed by a `check_content_access` pass that replaced
    // the step label with a placeholder. PR-14 deletes that pass, so the read
    // filters instead: a claim this viewer cannot read is `None` — the same
    // value a nonexistent id produces — and both render the identical 404.
    let claim = epigraph_db::ClaimRepository::get_by_id(
        &mut *read,
        &viewer,
        epigraph_core::ClaimId::from_uuid(claim_id),
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("DB error: {e}"),
    })?
    .ok_or(ApiError::NotFound {
        entity: "claim".to_string(),
        id: claim_id.to_string(),
    })?;

    let claim_row = ClaimProvRow {
        id: claim.id.into(),
        content: claim.content.clone(),
        trace_id: claim.trace_id.map(Into::into),
    };

    // Truncation only — there is no redacted spelling of this label any more.
    // Over 60 characters → first 57 + "...". Counted in characters: a byte
    // slice here panicked on multibyte content.
    let claim_label = super::text::ellipsize(&claim_row.content, 60, 57);

    let claim_step = ProvenanceStep {
        id: claim_row.id,
        entity_type: "claim".to_string(),
        label: claim_label,
    };

    // Helper: build evidence chains from target_ids
    //
    // The evidence read here is VIEWER-FILTERED, and that is not redundant with
    // the claim check at the top of `claim_provenance`. These ids come from the
    // claim's edges to evidence, and a claim may cite evidence belonging to
    // other claims — so "the caller may read the claim
    // this chain starts from" does not imply "the caller may read every piece
    // of evidence the chain passes through". The projected `properties` carries
    // a free-form `caption`, which is content.
    //
    // `&mut sqlx::PgConnection` and not a by-value `E: PgExecutor`: the loop
    // below issues one statement per evidence id, and a by-value executor is
    // moved by the first of them. The connection is the caller's, and the
    // caller is responsible for its stamping — nothing here can check that.
    async fn build_evidence_chains(
        conn: &mut sqlx::PgConnection,
        viewer: &epigraph_db::visibility::Viewer,
        claim_step: &ProvenanceStep,
        trace_step: Option<&ProvenanceStep>,
        evidence_target_ids: Vec<Uuid>,
    ) -> Result<Vec<ProvenanceChain>, ApiError> {
        let mut chains = Vec::new();
        for target_id in evidence_target_ids {
            let ev: Option<EvidenceProvRow> =
                epigraph_db::EvidenceRepository::detail_by_id(&mut *conn, viewer, target_id)
                    .await
                    .map_err(|e| ApiError::InternalError {
                        message: format!("DB error: {e}"),
                    })?
                    .map(|r| EvidenceProvRow {
                        id: r.id,
                        source_url: r.source_url,
                        properties: r.properties,
                    });

            if let Some(ev) = ev {
                let props = &ev.properties;
                let doi = props
                    .get("doi")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let caption = props.get("caption").and_then(|v| v.as_str()).unwrap_or("");
                let ev_type = props
                    .get("evidence_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("evidence");

                let label = if let Some(ref d) = doi {
                    format!("{ev_type}: {d}")
                } else if !caption.is_empty() {
                    caption.to_string()
                } else {
                    format!("Evidence {}", &ev.id.to_string()[..8])
                };

                let evidence_step = ProvenanceStep {
                    id: ev.id,
                    entity_type: "evidence".to_string(),
                    label,
                };

                let source_url = doi
                    .as_ref()
                    .map(|d| format!("https://doi.org/{d}"))
                    .or_else(|| ev.source_url.clone());

                let mut path = vec![claim_step.clone()];
                if let Some(ts) = trace_step {
                    path.push(ts.clone());
                }
                path.push(evidence_step);

                chains.push(ProvenanceChain {
                    path,
                    source_doi: doi,
                    source_url,
                });
            }
        }
        Ok(chains)
    }

    // 2. If the claim has a trace, read its step
    let trace_step = if let Some(trace_id) = claim_row.trace_id {
        // READ THROUGH THE VIEWER, and not redundant with the claim check
        // above for the same reason the evidence read below is not: `claims`
        // and `reasoning_traces` carry their own tenancy, and `claims.trace_id`
        // is a plain column — the trace a claim names need not be a trace that
        // claim owns. This was an inline, viewer-less `SELECT` against a tier-A
        // table in the route layer, which is also where CLAUDE.md says SQL may
        // not live; both are fixed by the same move.
        //
        // The projection is the RAW `reasoning_type` string, so the step label
        // is byte-identical to what this route returned before. See
        // `ReasoningTraceRepository::provenance_step_by_id` for why
        // `get_by_id` is the wrong reuse.
        let trace_row = epigraph_db::ReasoningTraceRepository::provenance_step_by_id(
            &mut *read,
            &viewer,
            epigraph_core::TraceId::from_uuid(trace_id),
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("DB error: {e}"),
        })?;

        trace_row.map(|trace| ProvenanceStep {
            id: trace.id,
            entity_type: "trace".to_string(),
            label: format!("{} ({:.2})", trace.reasoning_type, trace.confidence),
        })
    } else {
        None
    };

    // 3. One chain per evidence row the claim's edges lead to, through the
    // trace when there is one
    let evidence_ids =
        epigraph_db::EvidenceRepository::cited_evidence_ids(&mut *read, &viewer, claim_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("DB error: {e}"),
            })?;
    let mut chains = build_evidence_chains(
        &mut read,
        &viewer,
        &claim_step,
        trace_step.as_ref(),
        evidence_ids,
    )
    .await?;

    // 4. No evidence chain: the claim and its trace are the whole chain
    if chains.is_empty() {
        if let Some(trace_step) = trace_step {
            chains.push(ProvenanceChain {
                path: vec![claim_step, trace_step],
                source_doi: None,
                source_url: None,
            });
        }
    }

    Ok(Json(ProvenanceResponse { claim_id, chains }))
}

#[cfg(not(feature = "db"))]
pub async fn claim_provenance(
    State(_state): State<AppState>,
    Path(_claim_id): Path<Uuid>,
    Query(_params): Query<EvidenceAccessParams>,
) -> Result<Json<ProvenanceResponse>, ApiError> {
    Ok(Json(ProvenanceResponse {
        claim_id: _claim_id,
        chains: vec![],
    }))
}

// =============================================================================
// SUPPORTING / CONTRADICTING EVIDENCE
// =============================================================================

/// A single evidence item with edge context
#[derive(Debug, Serialize)]
pub struct EvidenceEdgeResponse {
    pub edge_id: Uuid,
    pub evidence_id: Uuid,
    pub evidence_content: Option<String>,
    pub strength: f64,
    pub created_at: String,
}

/// Response for supporting/contradicting evidence queries
#[derive(Debug, Serialize)]
pub struct ClaimEvidenceListResponse {
    pub claim_id: Uuid,
    pub relationship: String,
    pub evidence: Vec<EvidenceEdgeResponse>,
    pub total: usize,
}

/// Get all supporting evidence for a claim
///
/// `GET /api/v1/claims/:id/supporting-evidence`
///
/// Returns evidence whose `supports` edge (either stored spelling) points TO
/// this claim, joined with evidence details. The response's `relationship`
/// label is `SUPPORTS`.
#[cfg(feature = "db")]
pub async fn supporting_evidence(
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(_params): Query<EvidenceAccessParams>,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
) -> Result<Json<ClaimEvidenceListResponse>, ApiError> {
    evidence_by_relationship(
        &state,
        claim_id,
        &[epigraph_core::edge::relationships::SUPPORTS],
        "SUPPORTS",
        &viewer,
    )
    .await
}

/// Get all contradicting evidence for a claim
///
/// `GET /api/v1/claims/:id/contradicting-evidence`
///
/// Returns evidence whose edge to this claim argues AGAINST it, joined with
/// evidence details: both weakening relationships
/// (`epigraph_db::repos::edge::WEAKENING_RELATIONSHIPS`, `contradicts` and
/// `refutes`), each in either stored spelling. Every evidence write stores
/// its refuting edge as `refutes` (backlog 2d60f619); matching `CONTRADICTS`
/// alone made a claim refuted through that path look uncontested (backlog
/// 548a3c42). The response's `relationship` label stays `CONTRADICTS`.
#[cfg(feature = "db")]
pub async fn contradicting_evidence(
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(_params): Query<EvidenceAccessParams>,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
) -> Result<Json<ClaimEvidenceListResponse>, ApiError> {
    evidence_by_relationship(
        &state,
        claim_id,
        epigraph_db::repos::edge::WEAKENING_RELATIONSHIPS,
        "CONTRADICTS",
        &viewer,
    )
    .await
}

/// `relationships` is what the read matches (each in every stored spelling);
/// `label` is only the response's `relationship` field.
#[cfg(feature = "db")]
async fn evidence_by_relationship(
    state: &AppState,
    claim_id: Uuid,
    relationships: &[&str],
    label: &str,
    viewer: &epigraph_db::visibility::Viewer,
) -> Result<Json<ClaimEvidenceListResponse>, ApiError> {
    let mut read = state.read_as(viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "evidence_by_relationship",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // The gate used to be `check_content_access(pool, claim_id, agent_id)`,
    // early-returning an empty list on `Redacted`, with the evidence query
    // itself unfiltered. That empty-list SHAPE is kept deliberately: this
    // endpoint has never had a claim-existence check, so a nonexistent
    // `claim_id` already returns exactly this body, and a non-visible claim
    // returning the same body is therefore indistinguishable from a
    // nonexistent one (§8.5) — converting it to a 404 would newly disclose
    // which claim ids exist.
    //
    // What changed is that the filtering is now real rather than a post-pass:
    // the repo statement filters BOTH the edge and the evidence row, so even a
    // caller who reaches the query cannot pull `raw_content` it may not read.
    let rows = epigraph_db::EvidenceRepository::by_relationship_for_claim(
        &mut *read,
        viewer,
        claim_id,
        relationships,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("DB error: {e}"),
    })?;

    let evidence: Vec<EvidenceEdgeResponse> = rows
        .into_iter()
        .map(|r| EvidenceEdgeResponse {
            edge_id: r.edge_id,
            evidence_id: r.evidence_id,
            evidence_content: r.raw_content,
            strength: r.strength.unwrap_or(0.5),
            created_at: r.created_at.to_rfc3339(),
        })
        .collect();

    let total = evidence.len();
    Ok(Json(ClaimEvidenceListResponse {
        claim_id,
        relationship: label.to_string(),
        evidence,
        total,
    }))
}

#[cfg(not(feature = "db"))]
pub async fn supporting_evidence(
    State(_state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(_params): Query<EvidenceAccessParams>,
) -> Result<Json<ClaimEvidenceListResponse>, ApiError> {
    Ok(Json(ClaimEvidenceListResponse {
        claim_id,
        relationship: "SUPPORTS".to_string(),
        evidence: vec![],
        total: 0,
    }))
}

#[cfg(not(feature = "db"))]
pub async fn contradicting_evidence(
    State(_state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(_params): Query<EvidenceAccessParams>,
) -> Result<Json<ClaimEvidenceListResponse>, ApiError> {
    Ok(Json(ClaimEvidenceListResponse {
        claim_id,
        relationship: "CONTRADICTS".to_string(),
        evidence: vec![],
        total: 0,
    }))
}

// =============================================================================
// NON-DB STUBS (for testing without database)
// =============================================================================

#[cfg(not(feature = "db"))]
pub async fn create_edge(
    State(_state): State<AppState>,
    Json(_request): Json<CreateEdgeRequest>,
) -> Result<(StatusCode, Json<CreateEdgeResponse>), ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "database".to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn list_edges(
    State(_state): State<AppState>,
    Query(_params): Query<EdgeQueryParams>,
) -> Result<Json<Vec<EdgeResponse>>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "database".to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn claim_neighborhood(
    State(_state): State<AppState>,
    Path(_claim_id): Path<Uuid>,
    Query(_params): Query<NeighborhoodParams>,
) -> Result<Json<NeighborhoodResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "database".to_string(),
    })
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE: `test_valid_entity_types` was removed when entity-type validity
    // moved from the hardcoded `VALID_ENTITY_TYPES` const to the registry
    // cache. `is_valid_entity_type` now takes `&AppState` and reads a loaded
    // `entity_type_cache`, so validity is asserted against a real DB in the
    // db_tests `is_valid_entity_type_covers_all_seeded_types` (all 23 seeded
    // types incl. the 6 DB-only ones; rejects 'invalid'/''/'CLAIM'). A pure
    // no-DB unit test can no longer populate the cache.

    /// Every relationship a caller may write, sorted into: credits an agent
    /// with content (gated by `epigraph_db::credited_agent_end`), the
    /// document ingest's or the operator link's own (refused by name), or
    /// neither, with the reason. A relationship added to
    /// [`VALID_RELATIONSHIPS`] fails this test until it is sorted.
    #[test]
    fn every_relationship_is_sorted_for_agent_credit() {
        // Relations between claims, syntheses, traces, frames and other
        // non-agent nodes: an agent endpoint is not what they mean, and no
        // reader takes one as the agent's statement (the evidence detail's
        // agent is the evidence row's signer, not an `agent -> evidence`
        // edge).
        const STRUCTURAL: &[&str] = &[
            "supports",
            "contradicts",
            "corroborates",
            "refutes",
            "relates_to",
            "generalizes",
            "specializes",
            "elaborates",
            "derived_from",
            "uses_evidence",
            "challenges",
            "WITHIN_FRAME",
            "SCOPED_BY",
            "PERSPECTIVE_OF",
            "MEMBER_OF",
            "CONTRIBUTES_TO",
            "DERIVED_FROM",
            "RELATES_TO",
            "COORDINATED_WITH",
            "USES_TECHNIQUE",
            "MIRROR_NARRATIVE",
            "alternative_of",
            "same_source",
            "decomposes_to",
            "justifies",
            "section_follows",
            "continues_argument",
            "same_as",
            "refines",
            "cites",
            "qualifies",
            "SAME_MEANING_AS",
            "equivalent_to",
            "shifted_to",
            "revises",
            "enables",
            "has_method_capability",
            "concludes",
            "HAS_TRACE",
            "OBSERVED_DURING",
            "INFORMS",
            "BLOCKS",
            "GOVERNS",
            "FAILED_TO_COMPLETE",
            "RESOLVED_BY",
            "WAS_DERIVED_FROM",
            "REFINES",
            "COMPOSED_OF",
            "METHODOLOGY",
            "INSTANTIATES",
            "based_on",
        ];
        // Relations between agents and organizations, or an activity's
        // participants: they credit no agent with any claim's content.
        const BETWEEN_AGENTS: &[&str] = &[
            "AFFILIATED_WITH",
            "EMPLOYED_BY",
            "MANUFACTURED_BY",
            "associated_with",
            "used",
        ];
        for r in VALID_RELATIONSHIPS {
            let credits = epigraph_db::credited_agent_end("agent", "claim", r).is_some()
                || epigraph_db::credited_agent_end("claim", "agent", r).is_some();
            let reserved = r.eq_ignore_ascii_case(epigraph_db::OPERATED_BY_RELATIONSHIP)
                || epigraph_db::ingest_only_edge_refusal("paper", "claim", r).is_some();
            let neither = STRUCTURAL.contains(r) || BETWEEN_AGENTS.contains(r);
            assert_eq!(
                u8::from(credits) + u8::from(reserved && !credits) + u8::from(neither),
                1,
                "{r}: sort it into exactly one of credited, reserved or neither"
            );
        }
    }

    /// The closure-basis edge MCP `resolve_backlog_item` writes is one this
    /// route accepts: the allow-list and the tool name the one constant
    /// `epigraph_auth::relationships::JUSTIFIES_RELATIONSHIP`, byte for byte
    /// (not case-folded: `justifies` is outside the folded four).
    #[test]
    fn the_closure_basis_relationship_is_the_shared_constant() {
        let justifies = epigraph_auth::relationships::JUSTIFIES_RELATIONSHIP;
        assert_eq!(justifies, "justifies");
        assert!(VALID_RELATIONSHIPS.contains(&justifies));
        assert!(is_valid_relationship(justifies));
    }

    /// `AUTHORED` is the act's alone (backlog 5fb527c4): no spelling of it the
    /// act-only rule covers is in the allow-list, so the coded refusal in
    /// `create_edge` is the only answer a caller gets for it.
    #[test]
    fn the_act_only_authored_is_not_in_the_allow_list() {
        for r in VALID_RELATIONSHIPS {
            assert!(
                !epigraph_db::is_act_only_authored(r),
                "{r} is the act-only AUTHORED"
            );
        }
        for r in ["AUTHORED", "Authored", "authored"] {
            assert!(!is_valid_relationship(r), "{r}");
        }
    }

    /// `CORROBORATED` is the re-assertion act's alone (ownership spec P4): no
    /// spelling of it is in the allow-list, so the coded refusal in
    /// `create_edge` is the only answer a caller gets for it, while the
    /// evidence relationship `corroborates` stays allowed in both spellings.
    #[test]
    fn the_act_only_corroborated_is_not_in_the_allow_list() {
        for r in VALID_RELATIONSHIPS {
            assert!(
                !epigraph_db::is_act_only_corroborated(r),
                "{r} is the act-only CORROBORATED"
            );
        }
        for r in ["CORROBORATED", "Corroborated", "corroborated"] {
            assert!(!is_valid_relationship(r), "{r}");
        }
        for r in ["corroborates", "CORROBORATES"] {
            assert!(is_valid_relationship(r), "{r}");
        }
    }

    #[test]
    fn test_valid_relationships() {
        assert!(is_valid_relationship("supports"));
        assert!(is_valid_relationship("refutes"));
        assert!(is_valid_relationship("relates_to"));
        assert!(is_valid_relationship("generalizes"));
        assert!(is_valid_relationship("specializes"));
        assert!(is_valid_relationship("elaborates"));
        assert!(is_valid_relationship("authored_by"));
        assert!(is_valid_relationship("derived_from"));
        assert!(is_valid_relationship("uses_evidence"));
        assert!(is_valid_relationship("used"));
        assert!(is_valid_relationship("based_on"));
        // Inverted by ruling R-132 ("supersedes = revision only"; supersede
        // SPEC K12a): the lineage edge is the supersession act's, in every
        // spelling, and `create_edge` refuses it by name.
        assert!(!is_valid_relationship("supersedes"));
        assert!(!is_valid_relationship("SUPERSEDES"));
        assert!(is_lineage_relationship("supersedes"));
        assert!(is_lineage_relationship("SUPERSEDES"));
        assert!(is_lineage_relationship("Supersedes"));
        assert!(!is_lineage_relationship("supports"));
        assert!(!is_lineage_relationship("superseded"));
        assert!(is_valid_relationship("challenges"));
        assert!(is_valid_relationship("generated"));
        assert!(is_valid_relationship("attributed_to"));
        assert!(is_valid_relationship("associated_with"));
        assert!(is_valid_relationship("section_follows"));
        assert!(is_valid_relationship("continues_argument"));
        assert!(is_valid_relationship("INSTANTIATES"));
        assert!(is_valid_relationship("alternative_of"));
        assert!(!is_valid_relationship("invalid"));
        assert!(!is_valid_relationship(""));
    }

    /// `qualifies` (backlog 99582af7, a belief-neutral scope caveat) is
    /// accepted in its lower-case canonical spelling ONLY, per the U014 casing
    /// ruling. The whitelist already mixes cases for older relations
    /// (`derived_from`/`DERIVED_FROM`); an
    /// upper-case `QUALIFIES` alias would split one relation into two
    /// spellings that readers and the MCP twin treat differently.
    #[test]
    fn qualifies_is_valid_in_lower_case_only() {
        assert!(is_valid_relationship("qualifies"));
        assert!(!is_valid_relationship("QUALIFIES"));
        assert!(!is_valid_relationship("Qualifies"));
    }

    /// `shifted_to` (backlog 3e52ecff, belief-neutral temporal succession) is
    /// accepted in the one spelling migration 358's pair index and the MCP
    /// twin use. An upper-case alias would be a second relationship that the
    /// pair index, the recall re-rank and the merge paths do not cover.
    #[test]
    fn shifted_to_is_valid_in_lower_case_only() {
        assert!(is_valid_relationship("shifted_to"));
        assert!(!is_valid_relationship("SHIFTED_TO"));
        assert!(!is_valid_relationship("Shifted_To"));
    }

    /// The equivalence pair (backlog c64875db): the belief-neutral identity
    /// link `SAME_MEANING_AS` in its one upper-case spelling, and the
    /// evidential `equivalent_to` in its one lower-case spelling. Every other
    /// spelling of the equivalence name, the legacy `EQUIVALENT_TO` first, is
    /// not on the list and is refused by name in `create_edge`.
    #[test]
    fn same_meaning_as_and_equivalent_to_are_valid_in_one_spelling_each() {
        assert!(is_valid_relationship("SAME_MEANING_AS"));
        assert!(!is_valid_relationship("same_meaning_as"));
        assert!(!is_valid_relationship("Same_Meaning_As"));
        assert!(is_valid_relationship("equivalent_to"));
        for retired in ["EQUIVALENT_TO", "Equivalent_To"] {
            assert!(!is_valid_relationship(retired), "{retired}");
            assert!(
                epigraph_core::edge::relationships::is_retired_equivalence_spelling(retired),
                "{retired} is refused by name"
            );
        }
    }

    #[test]
    fn test_create_edge_request_deserializes() {
        let json = serde_json::json!({
            "source_id": "550e8400-e29b-41d4-a716-446655440000",
            "target_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            "source_type": "claim",
            "target_type": "claim",
            "relationship": "supports",
            "properties": {"strength": 0.8, "rationale": "provides evidence"}
        });
        let request: CreateEdgeRequest = serde_json::from_value(json).unwrap();
        assert_eq!(request.source_type, "claim");
        assert_eq!(request.relationship, "supports");
        assert!(request.properties.is_some());
        assert!(request.labels.is_none());
    }

    #[test]
    fn test_create_edge_request_minimal() {
        let json = serde_json::json!({
            "source_id": "550e8400-e29b-41d4-a716-446655440000",
            "target_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            "source_type": "claim",
            "target_type": "claim",
            "relationship": "supports"
        });
        let request: CreateEdgeRequest = serde_json::from_value(json).unwrap();
        assert!(request.properties.is_none());
        assert!(request.labels.is_none());
    }

    #[test]
    fn test_edge_response_serializes() {
        let response = EdgeResponse {
            id: Uuid::new_v4(),
            source_id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            source_type: "claim".to_string(),
            target_type: "claim".to_string(),
            relationship: "supports".to_string(),
            properties: serde_json::json!({"strength": 0.8}),
            valid_from: None,
            valid_to: None,
            candidate_state: None,
        };
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["source_type"], "claim");
        assert_eq!(json["relationship"], "supports");
    }

    #[test]
    fn test_self_loop_detection() {
        let id = Uuid::new_v4();
        // Same ID and same type = self-loop
        assert!(id == id && "claim" == "claim");
        // Same ID but different type = allowed
        assert!(id == id && "claim" != "agent");
    }

    #[test]
    fn test_neighborhood_params_defaults() {
        let json = serde_json::json!({});
        let params: NeighborhoodParams = serde_json::from_value(json).unwrap();
        assert!(params.depth.is_none());
    }

    #[test]
    fn test_neighborhood_params_with_depth() {
        let json = serde_json::json!({"depth": 1});
        let params: NeighborhoodParams = serde_json::from_value(json).unwrap();
        assert_eq!(params.depth, Some(1));
    }

    #[test]
    fn test_neighborhood_response_serializes() {
        let response = NeighborhoodResponse {
            center_id: Uuid::new_v4(),
            edges: vec![],
            connected_entity_ids: vec![Uuid::new_v4()],
            depth: 2,
            truncated: false,
        };
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["depth"], 2);
        assert!(json["edges"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_edge_query_params_deserializes() {
        let json = serde_json::json!({
            "source_id": "550e8400-e29b-41d4-a716-446655440000",
            "source_type": "claim"
        });
        let params: EdgeQueryParams = serde_json::from_value(json).unwrap();
        assert!(params.source_id.is_some());
        assert_eq!(params.source_type, Some("claim".to_string()));
        assert!(params.target_id.is_none());
        assert!(params.relationship.is_none());
    }

    #[test]
    fn test_edge_query_params_with_agent_id() {
        let json = serde_json::json!({
            "agent_id": "550e8400-e29b-41d4-a716-446655440000"
        });
        let params: EdgeQueryParams = serde_json::from_value(json).unwrap();
        assert!(params.agent_id.is_some());
        assert!(params.source_id.is_none());
    }

    #[test]
    fn test_neighborhood_params_with_agent_id() {
        let json =
            serde_json::json!({"depth": 2, "agent_id": "550e8400-e29b-41d4-a716-446655440000"});
        let params: NeighborhoodParams = serde_json::from_value(json).unwrap();
        assert_eq!(params.depth, Some(2));
        assert!(params.agent_id.is_some());
    }

    #[test]
    fn test_graph_access_params_defaults() {
        let json = serde_json::json!({});
        let params: GraphAccessParams = serde_json::from_value(json).unwrap();
        assert!(params.agent_id.is_none());
    }

    #[test]
    fn test_evidence_access_params_defaults() {
        let json = serde_json::json!({});
        let params: EvidenceAccessParams = serde_json::from_value(json).unwrap();
        assert!(params.agent_id.is_none());
    }

    #[test]
    fn test_claim_evidence_list_response_serializes() {
        let resp = ClaimEvidenceListResponse {
            claim_id: Uuid::new_v4(),
            relationship: "SUPPORTS".to_string(),
            evidence: vec![EvidenceEdgeResponse {
                edge_id: Uuid::new_v4(),
                evidence_id: Uuid::new_v4(),
                evidence_content: Some("test content".to_string()),
                strength: 0.8,
                created_at: "2026-02-24T00:00:00Z".to_string(),
            }],
            total: 1,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["relationship"], "SUPPORTS");
        assert_eq!(json["total"], 1);
        assert_eq!(json["evidence"][0]["strength"], 0.8);
    }

    #[test]
    fn test_evidence_edge_response_handles_null_content() {
        let resp = EvidenceEdgeResponse {
            edge_id: Uuid::new_v4(),
            evidence_id: Uuid::new_v4(),
            evidence_content: None,
            strength: 0.5,
            created_at: "2026-02-24T00:00:00Z".to_string(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json["evidence_content"].is_null());
    }
}

// =============================================================================
// DB-BACKED INTEGRATION TESTS
// =============================================================================

#[cfg(all(test, feature = "db"))]
mod db_tests {
    use super::*;
    use crate::state::{ApiConfig, AppState};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use http_body_util::BodyExt;
    use sqlx::PgPool;
    use tower::ServiceExt;

    // ── Test scaffolding ──

    /// Rebuild a connection URL for the database `pool` is connected to.
    ///
    /// `#[sqlx::test]` hands each arm a randomly-named private database but no
    /// URL, and [`test_state`] needs one to build its `ScopedPool`. Same move as
    /// `tests/viewer_fixture.rs::database_url_for` and
    /// `routes/search.rs::db_integration_tests::database_url_for`; duplicated
    /// because this is an in-crate `#[cfg(test)]` module and cannot reach the
    /// integration-test fixture.
    ///
    /// Without it the arms would seed the private database and the handler would
    /// read the SHARED one — a silent vacuous pass.
    async fn database_url_for(pool: &PgPool) -> String {
        let db: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(pool)
            .await
            .expect("current_database()");
        let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        // Strip the query string before touching the path, or `?sslmode=require`
        // would be mistaken for part of the database name.
        let (authority, query) = match base.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (base.as_str(), None),
        };
        let prefix = authority
            .trim_end_matches('/')
            .rsplit_once('/')
            .expect("DATABASE_URL must carry a database path")
            .0;
        match query {
            Some(q) => format!("{prefix}/{db}?{q}"),
            None => format!("{prefix}/{db}"),
        }
    }

    /// Build state AND prime the entity_types registry cache. `with_db` is
    /// sync and cannot load the cache, so every test path that reaches
    /// create_edge (whose sync validity gate reads the cache) MUST await this
    /// — an empty cache 400s all edge writes at validation.
    ///
    /// # Why this builds a `ScopedPool` rather than calling `AppState::with_db`
    ///
    /// Conversion shard 6 moved `list_edges` onto `AppState::read_as`, and
    /// `read_as` HARD-REFUSES a state whose `scoped` is `None` — that refusal is
    /// the fail-closed behaviour the conversion exists to establish, not an
    /// inconvenience to route around. `AppState::with_db` leaves `scoped: None`,
    /// so `list_edges_combines_source_target_relationship_filters` would have
    /// started returning 500 against the converted handler.
    ///
    /// The other tests here drive POST/PATCH handlers that this shard did not
    /// convert, and for them this is a no-op change of posture:
    /// `with_scoped_pool` sets `db_pool = scoped.inner().clone()`, the same pool
    /// they had before.
    ///
    /// # THIS MODULE'S `list_edges` ARM IS NOT A CONVERSION CONTROL, and the
    /// repair is what made it one no longer
    ///
    /// Because `with_scoped_pool` sets `db_pool = scoped.inner().clone()`, the
    /// converted and the unconverted spellings here read the SAME pool, so
    /// reverting `list_edges` to `&state.db_pool` changes not one observable row
    /// in `list_edges_combines_source_target_relationship_filters`. That arm
    /// asserts functional filtering and nothing about tenancy; it did not
    /// observe the conversion before this repair either, but the repair is what
    /// makes the sameness structural rather than incidental, so it is recorded
    /// here rather than left to be rediscovered.
    ///
    /// `crates/epigraph-api/tests/split_state/mod.rs::split_state` is
    /// the instrument that DOES observe it — it deliberately gives `db_pool` a
    /// separate downgraded pool — and `shard6_routes_scoped_read.rs`, which
    /// runs on it, is the only control on this handler's conversion.
    ///
    /// `DATABASE_URL` is read again rather than taken from `state.db_pool` on
    /// purpose: `no_unscoped_pool.rs`'s scanner does not cut `#[cfg(test)]` and
    /// its `SCAN_ROOT` is `crates/epigraph-api/src`, so a `state.db_pool` written
    /// in this helper would count as an unconverted site and silently re-raise
    /// the row this shard just lowered.
    async fn test_state(pool: PgPool) -> AppState {
        let url = database_url_for(&pool).await;
        let scoped = epigraph_db::ScopedPool::connect(&url, epigraph_db::SessionGucMode::Session)
            .await
            .expect("connect a scoped pool");
        let state = AppState::with_scoped_pool(scoped, ApiConfig::default());
        state
            .load_entity_type_cache()
            .await
            .expect("load entity_types cache");
        state
    }

    // The unauthenticated `edges_router` helper that used to sit here is gone.
    // PR-03 made the `Viewer` unforgeable and inverted the router to an
    // anonymous allowlist, so every one of these tests now goes through
    // `edges_router_with_auth`; a router with no `AuthContext` can no longer
    // reach a route that touches the database. Keeping it would have meant a
    // test helper that builds a request shape production can never serve.

    async fn parse_body(response: axum::response::Response) -> serde_json::Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Insert a system agent (mirrors `policies.rs::ensure_system_agent`) and
    /// return its id. Each call uses a fresh random pubkey so tests don't
    /// collide on the unique constraint.
    async fn ensure_system_agent(pool: &PgPool) -> Uuid {
        let mut pub_key = vec![0u8; 32];
        for b in pub_key.iter_mut() {
            *b = rand::random();
        }
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
        )
        .bind(&pub_key)
        .bind("api-edges-test")
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Insert a plain claim and return its id. Used as source/target for
    /// edge-creation tests so the entity-existence check passes.
    async fn seed_claim(pool: &PgPool, agent_id: Uuid, content: &str) -> Uuid {
        let content_hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO claims (content, content_hash, agent_id, truth_value, labels, properties) \
             VALUES ($1, $2, $3, 0.5, ARRAY[]::text[], '{}'::jsonb) RETURNING id",
        )
        .bind(content)
        .bind(content_hash.as_slice())
        .bind(agent_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    fn create_edge_body(
        source_id: Uuid,
        target_id: Uuid,
        relationship: &str,
        if_not_exists: bool,
    ) -> Body {
        Body::from(
            serde_json::to_vec(&serde_json::json!({
                "source_id": source_id,
                "target_id": target_id,
                "source_type": "claim",
                "target_type": "claim",
                "relationship": relationship,
                "if_not_exists": if_not_exists,
            }))
            .unwrap(),
        )
    }

    // ── Tests ──

    /// 0.A — POST /edges with `if_not_exists: true` is idempotent on the
    /// (source_id, target_id, relationship) triple.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_if_not_exists_returns_existing(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source_id = seed_claim(&pool, agent_id, "edge-test source").await;
        let target_id = seed_claim(&pool, agent_id, "edge-test target").await;

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        // First POST creates the edge.
        let resp1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/edges")
                    .header("content-type", "application/json")
                    .body(create_edge_body(source_id, target_id, "supports", true))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::CREATED);
        let body1: serde_json::Value = parse_body(resp1).await;
        let id1 = Uuid::parse_str(body1["id"].as_str().unwrap()).unwrap();

        // Second POST with the same (source, target, relationship) and
        // if_not_exists=true must return the same edge id with 200 OK
        // (not 201 Created — the row already exists).
        let resp2 = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/edges")
                    .header("content-type", "application/json")
                    .body(create_edge_body(source_id, target_id, "supports", true))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp2.status(),
            StatusCode::OK,
            "dedup hit must return 200, not 201"
        );
        let body2: serde_json::Value = parse_body(resp2).await;
        let id2 = Uuid::parse_str(body2["id"].as_str().unwrap()).unwrap();

        assert_eq!(
            id1, id2,
            "second if_not_exists POST must return existing edge id"
        );

        // Confirm exactly one edge row exists for the triple.
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM edges WHERE source_id = $1 AND target_id = $2 AND relationship = $3",
        )
        .bind(source_id)
        .bind(target_id)
        .bind("supports")
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
    }

    // ── Relation registry: the structural verbs `used` and `based_on` ──
    //
    // `epigraph_core::relation_registry` gives each its domain and range and
    // enforces them on write (backlog 0bd0d926): a run or activity `used` an
    // artifact or an instrument agent; an artifact is `based_on` an artifact.

    async fn seed_activity(pool: &PgPool) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO activities (activity_type, started_at) VALUES ('registry-test', now()) \
             RETURNING id",
        )
        .fetch_one(pool)
        .await
        .expect("seed activity")
    }

    async fn seed_artifact(pool: &PgPool, agent_id: Uuid, name: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO source_artifacts (agent_id, name) VALUES ($1, $2) RETURNING id",
        )
        .bind(agent_id)
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("seed source_artifact")
    }

    fn typed_edge_body(
        (source_id, source_type): (Uuid, &str),
        (target_id, target_type): (Uuid, &str),
        relationship: &str,
    ) -> Body {
        Body::from(
            serde_json::to_vec(&serde_json::json!({
                "source_id": source_id,
                "source_type": source_type,
                "target_id": target_id,
                "target_type": target_type,
                "relationship": relationship,
            }))
            .unwrap(),
        )
    }

    /// The type registry only: this pool is the harness superuser, whom row
    /// security does not bind. An application session reads no source artifact
    /// (537), so it is refused a new edge with an artifact end; pinned by
    /// `epigraph-db/tests/source_artifacts_activities_537.rs`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn used_and_based_on_are_written_between_their_registered_types(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let activity = seed_activity(&pool).await;
        let input = seed_artifact(&pool, agent_id, "registry input").await;
        let derived = seed_artifact(&pool, agent_id, "registry derived").await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        for (source, target, relationship) in [
            ((activity, "activity"), (input, "source_artifact"), "used"),
            ((activity, "activity"), (agent_id, "agent"), "used"),
            (
                (derived, "source_artifact"),
                (input, "source_artifact"),
                "based_on",
            ),
        ] {
            let (status, body) =
                post_edge(&router, typed_edge_body(source, target, relationship)).await;
            assert_eq!(status, StatusCode::CREATED, "{relationship}: {body}");
            let stored: (String, String, String) = sqlx::query_as(
                "SELECT source_type, target_type, relationship FROM edges WHERE id = $1",
            )
            .bind(body_id(&body, "id"))
            .fetch_one(&pool)
            .await
            .expect("stored edge");
            assert_eq!(
                stored,
                (
                    source.1.to_string(),
                    target.1.to_string(),
                    relationship.to_string()
                )
            );
        }
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn a_wrong_typed_used_or_based_on_is_refused_naming_the_types(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let activity = seed_activity(&pool).await;
        let artifact = seed_artifact(&pool, agent_id, "registry artifact").await;
        let a = seed_claim(&pool, agent_id, "registry claim a").await;
        let b = seed_claim(&pool, agent_id, "registry claim b").await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        for (source, target, relationship, wrong_end) in [
            ((a, "claim"), (b, "claim"), "used", "source"),
            ((activity, "activity"), (a, "claim"), "used", "target"),
            (
                (a, "claim"),
                (artifact, "source_artifact"),
                "based_on",
                "source",
            ),
            (
                (artifact, "source_artifact"),
                (a, "claim"),
                "based_on",
                "target",
            ),
        ] {
            let (status, body) =
                post_edge(&router, typed_edge_body(source, target, relationship)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{relationship}: {body}");
            let reason = body["details"]["reason"].as_str().unwrap_or_default();
            assert!(
                reason.starts_with(&format!("'{relationship}' takes a {wrong_end} of type")),
                "{relationship} {source:?} -> {target:?}: {body}"
            );
        }
        let written: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM edges WHERE relationship IN ('used', 'based_on')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(written, 0, "a refused edge is not written");
    }

    // ── Symmetric claim/claim relationships dedup on the UNORDERED pair ──
    //
    // `CONTRADICTS` / `CORROBORATES` between two claims are one fact about a
    // pair, not a per-submission event. `POST /edges` is the HTTP twin of MCP
    // `link_epistemic`, which already collapses both call orders onto one row;
    // before this, the REST route wrote each order as its own in-force row
    // (with its own factor and its own edge-keyed BBA), so one disagreement
    // was counted twice by DS / BP. The controls below pin the boundary of the
    // change: directional relationships and non-claim endpoints keep the
    // directional semantics.

    /// POST a JSON body to `/api/v1/edges`; return the status and parsed body.
    async fn post_edge(router: &Router, body: Body) -> (StatusCode, serde_json::Value) {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/edges")
                    .header("content-type", "application/json")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        (status, parse_body(resp).await)
    }

    /// In-force rows over the UNORDERED pair `{a, b}` with `relationship`, in
    /// any stored spelling of it (`relationship_spellings`), so a row written
    /// in another spelling is counted rather than hidden.
    async fn unordered_pair_count(pool: &PgPool, a: Uuid, b: Uuid, relationship: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM edges \
             WHERE LEAST(source_id, target_id) = LEAST($1, $2) \
               AND GREATEST(source_id, target_id) = GREATEST($1, $2) \
               AND relationship = ANY($3) \
               AND (valid_to IS NULL OR valid_to > now())",
        )
        .bind(a)
        .bind(b)
        .bind(epigraph_core::edge::relationships::relationship_spellings(
            relationship,
        ))
        .fetch_one(pool)
        .await
        .unwrap()
    }

    fn body_id(body: &serde_json::Value, field: &str) -> Uuid {
        Uuid::parse_str(
            body[field]
                .as_str()
                .unwrap_or_else(|| panic!("response has no `{field}`: {body}")),
        )
        .unwrap()
    }

    /// Every in-force or retired row over the UNORDERED pair `{a, b}` with
    /// `relationship` — the retired ones included, so a test can tell "the old
    /// row survived and a new one was written" from "the old row was reused".
    async fn unordered_pair_count_all(pool: &PgPool, a: Uuid, b: Uuid, relationship: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM edges \
             WHERE LEAST(source_id, target_id) = LEAST($1, $2) \
               AND GREATEST(source_id, target_id) = GREATEST($1, $2) \
               AND relationship = ANY($3)",
        )
        .bind(a)
        .bind(b)
        .bind(epigraph_core::edge::relationships::relationship_spellings(
            relationship,
        ))
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// The stored `(properties, valid_from, valid_to)` of edge `id`.
    async fn stored_edge_fields(
        pool: &PgPool,
        id: Uuid,
    ) -> (
        serde_json::Value,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) {
        sqlx::query_as("SELECT properties, valid_from, valid_to FROM edges WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// A timestamp field of a response body, parsed (the serializer may write
    /// `+00:00` where the request wrote `Z`, so strings are not compared).
    fn body_ts(body: &serde_json::Value, field: &str) -> Option<chrono::DateTime<chrono::Utc>> {
        body[field].as_str().map(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .unwrap_or_else(|e| panic!("`{field}` is not RFC 3339 ({e}): {body}"))
                .with_timezone(&chrono::Utc)
        })
    }

    fn ts(rfc3339: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(rfc3339)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    /// The payloads of the PERSISTED `events` rows of `event_type` naming
    /// `edge_id`, oldest first. The route handlers write these rows on the
    /// edge's own transaction (backlog 8fcc36a0); they used to push to an
    /// in-process store that nothing persisted.
    async fn persisted_edge_events(
        pool: &PgPool,
        event_type: &str,
        edge_id: Uuid,
    ) -> Vec<serde_json::Value> {
        sqlx::query_scalar(
            "SELECT payload FROM events \
              WHERE event_type = $1 AND payload->>'edge_id' = $2 \
              ORDER BY graph_version",
        )
        .bind(event_type)
        .bind(edge_id.to_string())
        .fetch_all(pool)
        .await
        .expect("read persisted edge events")
    }

    /// The stored `relationship` of edge `id`.
    async fn stored_relationship(pool: &PgPool, id: Uuid) -> String {
        sqlx::query_scalar("SELECT relationship FROM edges WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// Backlog 3ce5e00c: `POST /api/v1/edges` accepts a case-folded
    /// relationship in ANY ASCII case and stores (and answers with) the
    /// lower-case canonical spelling, the one MCP `link_epistemic` writes.
    /// Before, the whitelist was case-sensitive: `Contradicts` and the
    /// lower-case `corroborates` were 400s, and `SUPPORTS` was stored as sent,
    /// so one relationship lived in two spellings. A relationship outside the
    /// folded list keeps its exact spelling (`REFINES` is not `refines`).
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_accepts_and_canonicalises_mixed_case(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        for (asked, stored, if_not_exists) in [
            ("Contradicts", "contradicts", false),
            ("corroborates", "corroborates", false),
            ("SUPPORTS", "supports", false),
            ("SUPPORTS", "supports", true),
            ("REFUTES", "refutes", false),
            ("REFINES", "REFINES", false),
        ] {
            let a = seed_claim(&pool, agent_id, &format!("canon {asked} {if_not_exists} A")).await;
            let b = seed_claim(&pool, agent_id, &format!("canon {asked} {if_not_exists} B")).await;
            let (status, body) =
                post_edge(&router, create_edge_body(a, b, asked, if_not_exists)).await;
            assert_eq!(status, StatusCode::CREATED, "{asked}: {body}");
            assert_eq!(
                body["relationship"], stored,
                "{asked}: the response says what is stored"
            );
            let id = body_id(&body, "id");
            assert_eq!(
                stored_relationship(&pool, id).await,
                stored,
                "{asked} (if_not_exists={if_not_exists}) must be stored as {stored}"
            );
            // The `edge.added` staleness event names the stored spelling too:
            // a subscriber filtering on `supports` must see a `SUPPORTS` POST.
            let events = persisted_edge_events(&pool, "edge.added", id).await;
            let event = events
                .first()
                .unwrap_or_else(|| panic!("{asked}: no edge.added event for {id}"));
            assert_eq!(
                event["relationship"], stored,
                "{asked}: the edge.added event says what is stored"
            );
        }
        // Still refused: not a relationship in any spelling.
        let a = seed_claim(&pool, agent_id, "canon refused A").await;
        let b = seed_claim(&pool, agent_id, "canon refused B").await;
        let (status, body) = post_edge(&router, create_edge_body(a, b, "Supporting", false)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    /// Re-asserting a LEGACY upper-case link (a row written before the
    /// canonical spelling) in either spelling is a dedup hit on that row, not a
    /// second row: directional `SUPPORTS` with `if_not_exists`, and a symmetric
    /// `contradicts` over a reverse `CONTRADICTS`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_dedups_against_a_legacy_upper_case_row(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let a = seed_claim(&pool, agent_id, "legacy A").await;
        let b = seed_claim(&pool, agent_id, "legacy B").await;
        let legacy = |src: Uuid, tgt: Uuid, rel: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Uuid>(
                    "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                        relationship) \
                     VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
                )
                .bind(src)
                .bind(tgt)
                .bind(rel)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let supports = legacy(a, b, "SUPPORTS").await;
        let contradicts = legacy(b, a, "CONTRADICTS").await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        let (s1, body1) = post_edge(&router, create_edge_body(a, b, "supports", true)).await;
        assert_eq!(s1, StatusCode::OK, "a dedup hit is 200: {body1}");
        assert_eq!(body_id(&body1, "id"), supports);

        let (s2, body2) = post_edge(&router, create_edge_body(a, b, "contradicts", false)).await;
        assert_eq!(s2, StatusCode::OK, "a dedup hit is 200: {body2}");
        assert_eq!(body_id(&body2, "id"), contradicts);
        assert_eq!(
            unordered_pair_count_all(&pool, a, b, "contradicts").await,
            1
        );
    }

    /// `GET /api/v1/edges?relationship=` returns a legacy upper-case row and a
    /// canonical lower-case row whichever spelling the filter names (backlog
    /// 3ce5e00c), through the route rather than only at the repository.
    #[sqlx::test(migrations = "../../migrations")]
    async fn list_edges_relationship_filter_matches_both_spellings(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let a = seed_claim(&pool, agent_id, "list spelling A").await;
        let b = seed_claim(&pool, agent_id, "list spelling B").await;
        let c = seed_claim(&pool, agent_id, "list spelling C").await;
        let mut want = Vec::new();
        for (tgt, rel) in [(b, "SUPPORTS"), (c, "supports"), (c, "elaborates")] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship) \
                 VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
            )
            .bind(a)
            .bind(tgt)
            .bind(rel)
            .fetch_one(&pool)
            .await
            .unwrap();
            if rel != "elaborates" {
                want.push(id);
            }
        }
        want.sort();
        let state = test_state(pool.clone()).await;

        for asked in ["supports", "SUPPORTS"] {
            let router = edges_router_with_auth(state.clone(), auth_ctx(agent_id));
            let response = router
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/edges?source_id={a}&relationship={asked}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{asked}");
            let body: serde_json::Value = parse_body(response).await;
            let mut got: Vec<Uuid> = body
                .as_array()
                .expect("response is an array")
                .iter()
                .map(|e| body_id(e, "id"))
                .collect();
            got.sort();
            assert_eq!(got, want, "relationship={asked} must return both spellings");
        }
    }

    /// Shared body of the reverse-direction tests: `A <relationship> B`, then
    /// `B <relationship> A`, both with the given `if_not_exists`.
    async fn assert_reverse_symmetric_collapses(
        pool: PgPool,
        relationship: &str,
        if_not_exists: bool,
    ) {
        let agent_id = ensure_system_agent(&pool).await;
        let a = seed_claim(&pool, agent_id, &format!("symmetric {relationship} A")).await;
        let b = seed_claim(&pool, agent_id, &format!("symmetric {relationship} B")).await;

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let (s1, body1) =
            post_edge(&router, create_edge_body(a, b, relationship, if_not_exists)).await;
        assert_eq!(s1, StatusCode::CREATED, "first POST creates: {body1}");
        let id1 = body_id(&body1, "id");

        let (s2, body2) =
            post_edge(&router, create_edge_body(b, a, relationship, if_not_exists)).await;

        assert_eq!(
            unordered_pair_count(&pool, a, b, relationship).await,
            1,
            "`B {relationship} A` after `A {relationship} B` (if_not_exists={if_not_exists}) \
             is the same fact and must not write a second in-force row; \
             second response was {s2} {body2}"
        );
        assert_eq!(
            body_id(&body2, "id"),
            id1,
            "the reverse POST must return the existing edge"
        );
        assert_eq!(
            (body_id(&body2, "source_id"), body_id(&body2, "target_id")),
            (a, b),
            "the response reports the STORED orientation (A -> B), not the request's"
        );
        assert_eq!(s2, StatusCode::OK, "a dedup hit is 200, not 201");
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_symmetric_reverse_direction_returns_existing_edge(pool: PgPool) {
        assert_reverse_symmetric_collapses(pool, "CONTRADICTS", true).await;
    }

    /// Option A: the symmetric dedup does not depend on `if_not_exists`. The
    /// default (multi-emit) path is for verb-edges; a contradiction between two
    /// claims is a noun-fact, and the MCP twin is always idempotent.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_symmetric_reverse_direction_dedups_without_if_not_exists(pool: PgPool) {
        assert_reverse_symmetric_collapses(pool, "CONTRADICTS", false).await;
    }

    /// `CORROBORATES` is the other symmetric relationship REST admits; filed in
    /// both orders it is likewise one row, reported in the stored orientation.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_corroborates_reverse_direction_collapses(pool: PgPool) {
        assert_reverse_symmetric_collapses(pool, "CORROBORATES", false).await;
    }

    /// Option A covers the SAME direction too: `A CONTRADICTS B` filed twice
    /// without `if_not_exists` is one disagreement, not two (before, the
    /// second POST was 201 with a second in-force row).
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_symmetric_same_direction_repost_returns_stored_edge(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let a = seed_claim(&pool, agent_id, "same-direction A").await;
        let b = seed_claim(&pool, agent_id, "same-direction B").await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        let (s1, body1) = post_edge(&router, create_edge_body(a, b, "CONTRADICTS", false)).await;
        assert_eq!(s1, StatusCode::CREATED, "{body1}");
        let (s2, body2) = post_edge(&router, create_edge_body(a, b, "CONTRADICTS", false)).await;

        assert_eq!(
            unordered_pair_count(&pool, a, b, "CONTRADICTS").await,
            1,
            "a same-direction re-POST must not add a row; second response {s2} {body2}"
        );
        assert_eq!(s2, StatusCode::OK, "a dedup hit is 200, not 201: {body2}");
        assert_eq!(body_id(&body2, "id"), body_id(&body1, "id"));
    }

    /// The dedup is IN FORCE only: once `A CONTRADICTS B` is retired, a
    /// `B CONTRADICTS A` is a new disagreement and a new row (in its own
    /// orientation), not a silent 200 on the retired edge.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_symmetric_reasserted_after_retirement_is_a_new_edge(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let a = seed_claim(&pool, agent_id, "retired-then-reasserted A").await;
        let b = seed_claim(&pool, agent_id, "retired-then-reasserted B").await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        let (s1, body1) = post_edge(&router, create_edge_body(a, b, "CONTRADICTS", false)).await;
        assert_eq!(s1, StatusCode::CREATED, "{body1}");
        let id1 = body_id(&body1, "id");

        // Retire it through the route (an hour in the past, so the test does
        // not hinge on clock skew between this process and the database).
        let retire = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{id1}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "valid_to": chrono::Utc::now() - chrono::Duration::hours(1),
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(retire.status(), StatusCode::OK, "PATCH valid_to retires");
        assert_eq!(unordered_pair_count(&pool, a, b, "CONTRADICTS").await, 0);

        let (s2, body2) = post_edge(&router, create_edge_body(b, a, "CONTRADICTS", false)).await;
        assert_eq!(
            s2,
            StatusCode::CREATED,
            "a re-assertion after retirement is a new edge, not a dedup hit on the \
             retired one: {body2}"
        );
        let id2 = body_id(&body2, "id");
        assert_ne!(id2, id1, "the retired edge must not be returned");
        assert_eq!(
            (body_id(&body2, "source_id"), body_id(&body2, "target_id")),
            (b, a),
            "the new edge is stored in the request's orientation"
        );
        assert_eq!(unordered_pair_count(&pool, a, b, "CONTRADICTS").await, 1);
        assert_eq!(
            unordered_pair_count_all(&pool, a, b, "CONTRADICTS").await,
            2,
            "the retired row survives beside the new one"
        );
    }

    /// The symmetric arm writes its own INSERT, so it must persist the
    /// request's `properties` / `valid_from` / `valid_to` like the other arms;
    /// and on a reverse dedup hit it answers with the STORED values, not the
    /// second request's.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_symmetric_persists_properties_and_validity_window(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let a = seed_claim(&pool, agent_id, "windowed A").await;
        let b = seed_claim(&pool, agent_id, "windowed B").await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        let body = |src: Uuid, tgt: Uuid, props: serde_json::Value, from: &str, to: &str| {
            Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "source_id": src,
                    "target_id": tgt,
                    "source_type": "claim",
                    "target_type": "claim",
                    "relationship": "CONTRADICTS",
                    "properties": props,
                    "valid_from": from,
                    "valid_to": to,
                }))
                .unwrap(),
            )
        };
        let props1 = serde_json::json!({"note": "first", "weight": 0.7});
        let (from1, to1) = ("2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z");

        let (s1, body1) = post_edge(&router, body(a, b, props1.clone(), from1, to1)).await;
        assert_eq!(s1, StatusCode::CREATED, "{body1}");
        let id1 = body_id(&body1, "id");
        assert_eq!(
            body1["properties"], props1,
            "response carries the properties"
        );
        assert_eq!(body_ts(&body1, "valid_from"), Some(ts(from1)));
        assert_eq!(body_ts(&body1, "valid_to"), Some(ts(to1)));
        assert_eq!(
            stored_edge_fields(&pool, id1).await,
            (props1.clone(), Some(ts(from1)), Some(ts(to1))),
            "the stored row carries the request's properties and validity window"
        );

        // Reverse re-POST with a different (valid) payload: the stored values
        // win, and nothing is written.
        let (s2, body2) = post_edge(
            &router,
            body(
                b,
                a,
                serde_json::json!({"note": "second"}),
                "2026-02-01T00:00:00Z",
                "2098-01-01T00:00:00Z",
            ),
        )
        .await;
        assert_eq!(s2, StatusCode::OK, "{body2}");
        assert_eq!(body_id(&body2, "id"), id1);
        assert_eq!(
            body2["properties"], props1,
            "dedup hit reports STORED properties"
        );
        assert_eq!(body_ts(&body2, "valid_from"), Some(ts(from1)));
        assert_eq!(body_ts(&body2, "valid_to"), Some(ts(to1)));
        assert_eq!(
            stored_edge_fields(&pool, id1).await,
            (props1, Some(ts(from1)), Some(ts(to1))),
            "a dedup hit must not rewrite the stored row"
        );
        assert_eq!(unordered_pair_count(&pool, a, b, "CONTRADICTS").await, 1);
    }

    /// Negative control: `SUPPORTS` is DIRECTIONAL (A supports B is not B
    /// supports A), so the two orders are two distinct facts and two rows.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_directional_reverse_direction_stays_two_rows(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let a = seed_claim(&pool, agent_id, "directional A").await;
        let b = seed_claim(&pool, agent_id, "directional B").await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        let (s1, body1) = post_edge(&router, create_edge_body(a, b, "SUPPORTS", true)).await;
        let (s2, body2) = post_edge(&router, create_edge_body(b, a, "SUPPORTS", true)).await;
        assert_eq!(s1, StatusCode::CREATED, "{body1}");
        assert_eq!(s2, StatusCode::CREATED, "{body2}");
        assert_ne!(body_id(&body1, "id"), body_id(&body2, "id"));
        assert_eq!(unordered_pair_count(&pool, a, b, "SUPPORTS").await, 2);
    }

    /// Control on the claim/claim gate: migration 090's header records that
    /// `POST /edges` admits `CORROBORATES` between other entity types, where
    /// nothing has established the relationship is symmetric. An agent/claim
    /// `CORROBORATES` filed in both orders therefore stays two rows.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_symmetric_relationship_off_claim_pair_stays_directional(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let claim = seed_claim(&pool, agent_id, "claim endpoint").await;
        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));

        let typed = |src: Uuid, src_type: &str, tgt: Uuid, tgt_type: &str| {
            Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "source_id": src,
                    "target_id": tgt,
                    "source_type": src_type,
                    "target_type": tgt_type,
                    "relationship": "CORROBORATES",
                    "if_not_exists": true,
                }))
                .unwrap(),
            )
        };
        let (s1, body1) = post_edge(&router, typed(agent_id, "agent", claim, "claim")).await;
        let (s2, body2) = post_edge(&router, typed(claim, "claim", agent_id, "agent")).await;
        // Both must be real creations; a 4xx here would make the count below
        // pass for the wrong reason.
        assert_eq!(s1, StatusCode::CREATED, "agent -> claim: {body1}");
        assert_eq!(s2, StatusCode::CREATED, "claim -> agent: {body2}");
        assert_ne!(body_id(&body1, "id"), body_id(&body2, "id"));
        assert_eq!(
            unordered_pair_count(&pool, agent_id, claim, "CORROBORATES").await,
            2
        );
    }

    /// 0.B — GET /edges combines source_id, target_id, and relationship
    /// filters at the SQL layer (AND-composed), not first-non-null cascade.
    #[sqlx::test(migrations = "../../migrations")]
    async fn list_edges_combines_source_target_relationship_filters(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let a = seed_claim(&pool, agent_id, "claim A").await;
        let b = seed_claim(&pool, agent_id, "claim B").await;
        let c = seed_claim(&pool, agent_id, "claim C").await;

        // Three edges sharing source A:
        //   A -SUPPORTS-> B  (the one we expect to match)
        //   A -CORROBORATES-> B
        //   A -SUPPORTS-> C
        let _ab_supports =
            EdgeRepository::create(&pool, a, "claim", b, "claim", "SUPPORTS", None, None, None)
                .await
                .unwrap();
        let _ab_corroborates = EdgeRepository::create(
            &pool,
            a,
            "claim",
            b,
            "claim",
            "CORROBORATES",
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let _ac_supports =
            EdgeRepository::create(&pool, a, "claim", c, "claim", "SUPPORTS", None, None, None)
                .await
                .unwrap();

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/edges?source_id={a}&target_id={b}&relationship=SUPPORTS"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body: serde_json::Value = parse_body(response).await;
        let edges = body.as_array().expect("response is an array");
        assert_eq!(
            edges.len(),
            1,
            "expected exactly one edge matching all three filters; got {}",
            edges.len()
        );
        assert_eq!(edges[0]["source_id"], serde_json::json!(a));
        assert_eq!(edges[0]["target_id"], serde_json::json!(b));
        // Stored, and so returned, in the canonical spelling (backlog 3ce5e00c).
        assert_eq!(edges[0]["relationship"], serde_json::json!("supports"));
    }

    /// 0.C — PATCH /edges/:id sets `valid_to` on the targeted edge.
    #[sqlx::test(migrations = "../../migrations")]
    async fn patch_edge_sets_valid_to(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source = seed_claim(&pool, agent_id, "valid-to source").await;
        let target = seed_claim(&pool, agent_id, "valid-to target").await;
        let edge_id = EdgeRepository::create(
            &pool, source, "claim", target, "claim", "SUPPORTS", None, None, None,
        )
        .await
        .unwrap();

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let cutoff = chrono::Utc::now();
        let response = router
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "valid_to": cutoff,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body: serde_json::Value = parse_body(response).await;
        assert!(
            !body["valid_to"].is_null(),
            "valid_to must be set on response"
        );

        let stored: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT valid_to FROM edges WHERE id = $1")
                .bind(edge_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(stored.is_some(), "valid_to must be persisted");
    }

    /// 0.C — PATCH /edges/:id shallow-merges `properties` (existing keys
    /// preserved, new keys added, overlapping keys overwritten).
    #[sqlx::test(migrations = "../../migrations")]
    async fn patch_edge_merges_properties(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source = seed_claim(&pool, agent_id, "merge-props source").await;
        let target = seed_claim(&pool, agent_id, "merge-props target").await;
        let edge_id = EdgeRepository::create(
            &pool,
            source,
            "claim",
            target,
            "claim",
            "SUPPORTS",
            Some(serde_json::json!({"weight": 0.7, "source": "drainer"})),
            None,
            None,
        )
        .await
        .unwrap();

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let response = router
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "properties": {"weight": 0.9, "note": "rebalanced"},
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let stored: serde_json::Value =
            sqlx::query_scalar("SELECT properties FROM edges WHERE id = $1")
                .bind(edge_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            stored["weight"],
            serde_json::json!(0.9),
            "overlapping key overwritten"
        );
        assert_eq!(
            stored["source"],
            serde_json::json!("drainer"),
            "preexisting key preserved"
        );
        assert_eq!(
            stored["note"],
            serde_json::json!("rebalanced"),
            "new key added"
        );
    }

    /// 0.C — PATCH /edges/:id with empty body returns 400.
    #[sqlx::test(migrations = "../../migrations")]
    async fn patch_edge_rejects_empty_body(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source = seed_claim(&pool, agent_id, "empty source").await;
        let target = seed_claim(&pool, agent_id, "empty target").await;
        let edge_id = EdgeRepository::create(
            &pool, source, "claim", target, "claim", "SUPPORTS", None, None, None,
        )
        .await
        .unwrap();

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let response = router
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // ─────────────────────────────────────────────────────────────────────
    // Auth-backed test scaffolding (mirrors `routes/claims.rs` pattern).
    // Used by review-followup tests that assert provenance writes and
    // event emissions from create_edge / patch_edge handlers.
    // ─────────────────────────────────────────────────────────────────────

    use crate::middleware::bearer::AuthContext;
    use crate::middleware::ClientType;
    use axum::Extension;

    /// Insert a real `oauth_clients` row so provenance_log FK succeeds.
    /// Mirrors `routes/claims.rs::insert_oauth_client`.
    async fn insert_oauth_client(pool: &PgPool, client_id: Uuid) {
        sqlx::query(
            r#"INSERT INTO oauth_clients
               (id, client_id, client_name, client_type, allowed_scopes, granted_scopes, status, created_at, updated_at)
               VALUES ($1, $2, 'edges-test-client', 'human',
                       ARRAY['edges:write'], ARRAY['edges:write'], 'active', NOW(), NOW())
               ON CONFLICT (id) DO NOTHING"#,
        )
        .bind(client_id)
        .bind(client_id.to_string())
        .execute(pool)
        .await
        .expect("upsert oauth_client");
    }

    /// Build an AuthContext with `edges:write` scope.
    fn auth_ctx(client_id: Uuid) -> AuthContext {
        AuthContext {
            client_id,
            agent_id: Some(client_id),
            owner_id: Some(client_id),
            client_type: ClientType::Service,
            scopes: vec!["edges:write".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    /// Edges router with an injected AuthContext extension. Required for
    /// tests that exercise the provenance / scope-check code path.
    fn edges_router_with_auth(state: AppState, auth: AuthContext) -> Router {
        Router::new()
            .route("/api/v1/edges", post(create_edge).get(list_edges))
            .route(
                "/api/v1/edges/:id",
                axum::routing::patch(patch_edge).delete(delete_edge),
            )
            .layer(Extension(auth))
            .with_state(state)
    }

    // ─────────────────────────────────────────────────────────────────────
    // C1 — `if_not_exists` dedup hit must NOT duplicate side effects.
    // ─────────────────────────────────────────────────────────────────────

    /// Dedup hit must surface the STORED row (not the request fields), and
    /// must respond 200 OK rather than 201 Created. Two POSTs with different
    /// `properties` payloads at the same (source, target, relationship)
    /// triple — the second response must reflect the first POST's stored
    /// properties verbatim.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_if_not_exists_dedup_hit_returns_stored_row(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source_id = seed_claim(&pool, agent_id, "stored-row source").await;
        let target_id = seed_claim(&pool, agent_id, "stored-row target").await;

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        // First POST stores properties = {"weight": 0.7, "from": "first"}.
        let first_body = Body::from(
            serde_json::to_vec(&serde_json::json!({
                "source_id": source_id,
                "target_id": target_id,
                "source_type": "claim",
                "target_type": "claim",
                "relationship": "supports",
                "properties": {"weight": 0.7, "from": "first"},
                "if_not_exists": true,
            }))
            .unwrap(),
        );
        let resp1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/edges")
                    .header("content-type", "application/json")
                    .body(first_body)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::CREATED);

        // Second POST attempts to store DIFFERENT properties at the same
        // (source, target, relationship). The dedup hit MUST return the
        // ORIGINAL stored properties — NOT the new request's properties.
        let second_body = Body::from(
            serde_json::to_vec(&serde_json::json!({
                "source_id": source_id,
                "target_id": target_id,
                "source_type": "claim",
                "target_type": "claim",
                "relationship": "supports",
                "properties": {"weight": 0.99, "from": "second"},
                "if_not_exists": true,
            }))
            .unwrap(),
        );
        let resp2 = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/edges")
                    .header("content-type", "application/json")
                    .body(second_body)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp2.status(),
            StatusCode::OK,
            "dedup hit must respond 200 OK, not 201 Created"
        );
        let body2: serde_json::Value = parse_body(resp2).await;
        assert_eq!(
            body2["properties"]["weight"],
            serde_json::json!(0.7),
            "response must surface STORED properties (0.7), not the request's (0.99)"
        );
        assert_eq!(
            body2["properties"]["from"],
            serde_json::json!("first"),
            "response must surface STORED properties (\"first\"), not the request's (\"second\")"
        );
    }

    /// Dedup hit must SKIP provenance recording — second POST should not
    /// add a provenance_log row (only one row per edge_id, from the first
    /// POST). Requires AuthContext to drive the provenance code path.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_edge_if_not_exists_dedup_hit_skips_provenance(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source_id = seed_claim(&pool, agent_id, "prov-skip source").await;
        let target_id = seed_claim(&pool, agent_id, "prov-skip target").await;

        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;

        // A `ScopedPool`-built state: since migration 120 the create route
        // writes on a caller-stamped transaction (`AppState::write_as`), which
        // refuses a state with no `ScopedPool`.
        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(client_id));

        let make_body = || {
            Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "source_id": source_id,
                    "target_id": target_id,
                    "source_type": "claim",
                    "target_type": "claim",
                    "relationship": "supports",
                    "if_not_exists": true,
                }))
                .unwrap(),
            )
        };

        // First POST: create + provenance row.
        let resp1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/edges")
                    .header("content-type", "application/json")
                    .body(make_body())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::CREATED);
        let body1: serde_json::Value = parse_body(resp1).await;
        let edge_id = Uuid::parse_str(body1["id"].as_str().unwrap()).unwrap();

        // Second POST: dedup hit, must NOT add a second provenance row.
        let resp2 = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/edges")
                    .header("content-type", "application/json")
                    .body(make_body())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);

        let prov_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM provenance_log WHERE record_type = 'edge' AND record_id = $1",
        )
        .bind(edge_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            prov_count, 1,
            "expected exactly one provenance row across two if_not_exists POSTs (dedup hit must skip)"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // C2 — PATCH /edges/:id must reject non-object `properties`.
    // ─────────────────────────────────────────────────────────────────────

    /// PATCH with `properties` set to a JSON array (or any non-object)
    /// must 400 — Postgres `'{"a":1}'::jsonb || '[1]'::jsonb` silently
    /// produces an array, corrupting the column type.
    #[sqlx::test(migrations = "../../migrations")]
    async fn patch_edge_rejects_non_object_properties(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source = seed_claim(&pool, agent_id, "non-object source").await;
        let target = seed_claim(&pool, agent_id, "non-object target").await;
        let edge_id = EdgeRepository::create(
            &pool, source, "claim", target, "claim", "SUPPORTS", None, None, None,
        )
        .await
        .unwrap();

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let response = router
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "properties": [1, 2, 3],
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = parse_body(response).await;
        // ApiError::ValidationError serializes the field/reason in the body.
        let body_str = body.to_string();
        assert!(
            body_str.contains("properties") && body_str.contains("object"),
            "expected error to mention 'properties' and 'object'; got: {body_str}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // I1 — PATCH provenance must record a diff payload (not a degenerate
    // hash of the bare edge id).
    // ─────────────────────────────────────────────────────────────────────

    /// Two PATCHes with different bodies must produce provenance rows with
    /// different `content_hash` values. Pre-fix, the hash was `blake3(id)`,
    /// which is identical across patches — losing all diff information.
    #[sqlx::test(migrations = "../../migrations")]
    async fn patch_edge_records_diff_provenance(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source = seed_claim(&pool, agent_id, "diff-prov source").await;
        let target = seed_claim(&pool, agent_id, "diff-prov target").await;
        let edge_id = EdgeRepository::create(
            &pool,
            source,
            "claim",
            target,
            "claim",
            "SUPPORTS",
            Some(serde_json::json!({"weight": 0.5})),
            None,
            None,
        )
        .await
        .unwrap();

        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;

        // A `ScopedPool`-built state: the patch route writes on a
        // caller-stamped transaction since migration 120.
        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(client_id));

        // First PATCH: bumps weight.
        let resp1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "properties": {"weight": 0.7},
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // Second PATCH: different body — adds a tag.
        let resp2 = router
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "properties": {"tag": "reviewed"},
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);

        // Two provenance rows, with different content_hash values.
        let hashes: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT content_hash FROM provenance_log \
             WHERE record_type = 'edge' AND record_id = $1 AND action = 'patch' \
             ORDER BY created_at",
        )
        .bind(edge_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(hashes.len(), 2, "expected two patch provenance rows");
        assert_ne!(
            hashes[0], hashes[1],
            "different patch bodies must produce different content_hash values"
        );

        // patch_payload column must be populated (not NULL) and reflect the
        // diff that was applied.
        let payloads: Vec<Option<serde_json::Value>> = sqlx::query_scalar(
            "SELECT patch_payload FROM provenance_log \
             WHERE record_type = 'edge' AND record_id = $1 AND action = 'patch' \
             ORDER BY created_at",
        )
        .bind(edge_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(
            payloads[0].is_some() && payloads[1].is_some(),
            "patch_payload must be recorded for both patches"
        );
        assert_ne!(
            payloads[0], payloads[1],
            "patch_payload must reflect the per-PATCH diff, not be a constant"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // I2 — PATCH must emit `edge.updated`, and `edge.retired` when
    // `valid_to` is set. Mirrors create_edge / delete_edge event semantics.
    // ─────────────────────────────────────────────────────────────────────

    /// PATCH that sets only `properties` (no valid_to) emits `edge.updated`
    /// but NOT `edge.retired`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn patch_edge_emits_updated_event(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source = seed_claim(&pool, agent_id, "evt-updated source").await;
        let target = seed_claim(&pool, agent_id, "evt-updated target").await;
        let edge_id = EdgeRepository::create(
            &pool,
            source,
            "claim",
            target,
            "claim",
            "SUPPORTS",
            Some(serde_json::json!({"weight": 0.5})),
            None,
            None,
        )
        .await
        .unwrap();

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let resp = router
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "properties": {"weight": 0.9},
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Read from the persisted `events` table, scoped to this test's edge.
        assert_eq!(
            persisted_edge_events(&pool, "edge.updated", edge_id)
                .await
                .len(),
            1,
            "expected exactly one persisted edge.updated event for this edge_id"
        );
        assert_eq!(
            persisted_edge_events(&pool, "edge.retired", edge_id)
                .await
                .len(),
            0,
            "edge.retired must NOT fire when valid_to is not set"
        );
    }

    /// Backlog 8fcc36a0: `POST /api/v1/edges` and `DELETE /api/v1/edges/:id`
    /// PERSIST `edge.added` / `edge.deleted` to the `events` table, on the
    /// edge's own transaction. They used to be pushed to an in-process store
    /// that nothing persisted, so a restart (a rebuilt `AppState`, a new
    /// process) lost them and MCP `list_events` never saw them. Read straight
    /// from the table, not through `GET /api/v1/events`, whose old merge of
    /// that process-global store would answer the same either way.
    ///
    /// A dedup hit (`if_not_exists` on an existing edge) persists nothing more.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_and_delete_edge_persist_their_events(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source = seed_claim(&pool, agent_id, "evt-persist source").await;
        let target = seed_claim(&pool, agent_id, "evt-persist target").await;

        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));
        let (status, body) =
            post_edge(&router, create_edge_body(source, target, "supports", true)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let edge_id = body_id(&body, "id");
        let (status, body) =
            post_edge(&router, create_edge_body(source, target, "supports", true)).await;
        assert_eq!(status, StatusCode::OK, "the dedup hit: {body}");
        // The state that served the writes is gone; the rows are not.
        drop(router);

        let added = persisted_edge_events(&pool, "edge.added", edge_id).await;
        assert_eq!(
            added,
            vec![serde_json::json!({
                "edge_id": edge_id,
                "source_type": "claim",
                "source_id": source,
                "target_type": "claim",
                "target_id": target,
                "relationship": "supports",
            })],
            "exactly one persisted edge.added, the dedup hit adding none"
        );
        let actor: Option<Uuid> = sqlx::query_scalar(
            "SELECT actor_id FROM events \
              WHERE event_type = 'edge.added' AND payload->>'edge_id' = $1",
        )
        .bind(edge_id.to_string())
        .fetch_one(&pool)
        .await
        .expect("the edge.added actor");
        assert_eq!(actor, Some(agent_id), "attributed to the caller's agent");

        let router = edges_router_with_auth(test_state(pool.clone()).await, auth_ctx(agent_id));
        let resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            persisted_edge_events(&pool, "edge.deleted", edge_id).await,
            vec![serde_json::json!({ "edge_id": edge_id })],
            "exactly one persisted edge.deleted"
        );
    }

    /// PATCH that sets `valid_to` emits BOTH `edge.updated` and
    /// `edge.retired`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn patch_edge_emits_retired_event_when_valid_to_set(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let source = seed_claim(&pool, agent_id, "evt-retired source").await;
        let target = seed_claim(&pool, agent_id, "evt-retired target").await;
        let edge_id = EdgeRepository::create(
            &pool, source, "claim", target, "claim", "SUPPORTS", None, None, None,
        )
        .await
        .unwrap();

        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let cutoff = chrono::Utc::now();
        let resp = router
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/edges/{edge_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "valid_to": cutoff,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        for event_type in ["edge.updated", "edge.retired"] {
            assert_eq!(
                persisted_edge_events(&pool, event_type, edge_id)
                    .await
                    .len(),
                1,
                "expected exactly one persisted {event_type} event for this edge_id"
            );
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // entity_types registry (Phase 1 + Phase 2)
    // ═══════════════════════════════════════════════════════════════════════

    /// All 24 seeded types are valid; the 6 DB-only ones the old Rust list
    /// omitted are present; case-variants and junk are rejected. This absorbs
    /// the ex-`edges_validation.rs::synthesis_entity_type_is_valid` coverage.
    #[sqlx::test(migrations = "../../migrations")]
    async fn is_valid_entity_type_covers_all_seeded_types(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let mut conn = pool.acquire().await.expect("acquire");
        // The 6 DB-only types + synthesis (ex-external test) + a core sample.
        for t in [
            "source_artifact",
            "span",
            "entity",
            "task",
            "event",
            "workflow",
            "synthesis",
            "coalition",
            "propaganda_technique",
            "claim",
            "node",
            "frame",
            // Seeded by migration 094 (backlog 895a74e5): `public.methods` has
            // existed since 001 but migration 054 omitted its registry row, so
            // after 055 swapped the static CHECK for an FK every method edge
            // was refused.
            "method",
        ] {
            assert!(
                is_valid_entity_type(&state, &mut conn, t).await,
                "{t} should be valid"
            );
        }
        // Exactly the 24 seeded rows (23 from migration 054 + `method` from 094).
        assert_eq!(valid_entity_type_names(&state).len(), 24);
        // Rejections.
        for bad in ["invalid", "", "CLAIM", "public.claims"] {
            assert!(
                !is_valid_entity_type(&state, &mut conn, bad).await,
                "{bad:?} must be invalid"
            );
        }
    }

    /// Single-source-of-truth: every cached key is `is_valid_entity_type==true`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn every_cached_key_is_valid(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let keys = valid_entity_type_names(&state);
        assert!(!keys.is_empty());
        for k in keys {
            assert!(is_valid_entity_type(&state, &mut conn, &k).await);
        }
    }

    /// #344 regression: claim→{frame,perspective,analysis,experiment_result}
    /// against REAL rows returns 201, not 404. These are the types the old
    /// hardcoded `entity_exists` match omitted (it fell to `_ => false`).
    #[sqlx::test(migrations = "../../migrations")]
    async fn regression_344_claim_to_non_claim_targets(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let claim = seed_claim(&pool, agent_id, "src claim #344").await;

        // Seed a real row of each target type (schemas per migrations 001/023).
        let frame: Uuid = sqlx::query_scalar(
            "INSERT INTO frames (name, hypotheses) VALUES ('f-344', ARRAY['h1','h2']) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let perspective: Uuid =
            sqlx::query_scalar("INSERT INTO perspectives (name) VALUES ('p-344') RETURNING id")
                .fetch_one(&pool)
                .await
                .unwrap();
        let analysis: Uuid = sqlx::query_scalar(
            "INSERT INTO analyses (analysis_type, method_description, agent_id) \
             VALUES ('gap', 'x', $1) RETURNING id",
        )
        .bind(agent_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let experiment: Uuid = sqlx::query_scalar(
            "INSERT INTO experiments (hypothesis_id, created_by) VALUES ($1, $2) RETURNING id",
        )
        .bind(claim)
        .bind(agent_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let exp_result: Uuid = sqlx::query_scalar(
            "INSERT INTO experiment_results (experiment_id, data_source) \
             VALUES ($1, 'manual') RETURNING id",
        )
        .bind(experiment)
        .fetch_one(&pool)
        .await
        .unwrap();

        let state = test_state(pool.clone()).await;

        // Primary assertion: the HTTP contract. create_edge claim->{these four}
        // through the real router must return 201 CREATED (not the pre-#344 404
        // the hardcoded `entity_exists` match produced by falling to `_ =>
        // false`). This exercises request wiring + the FK/trigger path, not just
        // the internal helper.
        for (ttype, tid) in [
            ("frame", frame),
            ("perspective", perspective),
            ("analysis", analysis),
            ("experiment_result", exp_result),
        ] {
            let router = edges_router_with_auth(state.clone(), auth_ctx(agent_id));
            let body = Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "source_id": claim,
                    "target_id": tid,
                    "source_type": "claim",
                    "target_type": ttype,
                    // `relates_to` is in VALID_RELATIONSHIPS; using an invalid
                    // relationship would 400 and be misread as a type failure.
                    "relationship": "relates_to",
                }))
                .unwrap(),
            );
            let resp = router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/edges")
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::CREATED,
                "create_edge claim->{ttype} must be 201, not 404 (#344 regression)"
            );
        }

        // Supplement: the internal existence helper resolves each real row.
        let mut conn = pool.acquire().await.expect("acquire");
        for (ttype, tid) in [
            ("frame", frame),
            ("perspective", perspective),
            ("analysis", analysis),
            ("experiment_result", exp_result),
        ] {
            let ok = entity_exists(&state, &mut conn, tid, ttype).await.unwrap();
            assert!(ok, "entity_exists({ttype}) against a real row must be true");
        }
    }

    /// Optional-table tolerance: on a CI DB with no `syntheses` table,
    /// entity_exists('synthesis', id) is Ok(false) — never a 500.
    #[sqlx::test(migrations = "../../migrations")]
    async fn optional_table_absent_returns_ok_false(pool: PgPool) {
        // syntheses does not exist in epigraph migrations.
        let state = test_state(pool.clone()).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let got = entity_exists(&state, &mut conn, Uuid::new_v4(), "synthesis").await;
        assert!(
            matches!(got, Ok(false)),
            "optional absent -> Ok(false); got {got:?}"
        );
    }

    /// Owned-table loudness: an is_optional=false type whose table is absent
    /// yields InternalError (fail-loud), not a silent false.
    #[sqlx::test(migrations = "../../migrations")]
    async fn owned_table_absent_is_internal_error(pool: PgPool) {
        // Register a NON-core owned type pointing at a table that doesn't exist,
        // then load the cache so table_present=false with is_optional=false.
        sqlx::query(
            "INSERT INTO entity_types (type_name, table_name, is_optional, is_core, tenancy_tier) \
             VALUES ('phantom_owned', 'does_not_exist_tbl', false, false, 'derived')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let state = test_state(pool.clone()).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let got = entity_exists(&state, &mut conn, Uuid::new_v4(), "phantom_owned").await;
        assert!(
            matches!(got, Err(ApiError::InternalError { .. })),
            "owned absent -> InternalError; got {got:?}"
        );
    }

    /// Injection at rest: the CHECK regexes reject metacharacter-laden
    /// table_name values.
    #[sqlx::test(migrations = "../../migrations")]
    async fn injection_check_rejects_bad_table_name(pool: PgPool) {
        for bad in ["claims; DROP TABLE claims", "a\"b", "public.claims"] {
            let res = sqlx::query(
                // `tenancy_tier` is supplied so this still tests the table_name
                // CHECK regex. Migration 069 dropped the column's DEFAULT, so
                // omitting it would make every iteration fail with 23502 and the
                // test would pass for the wrong reason.
                "INSERT INTO entity_types (type_name, table_name, is_core, tenancy_tier) \
                 VALUES ('inj_t', $1, false, 'derived')",
            )
            .bind(bad)
            .execute(&pool)
            .await;
            assert!(res.is_err(), "CHECK must reject table_name={bad:?}");
        }
    }

    /// Injection defense-in-depth: a doctored cache entry with a bad identifier
    /// yields Ok(false) via is_pg_ident — SQL is never built.
    #[sqlx::test(migrations = "../../migrations")]
    async fn injection_doctored_cache_entry_never_builds_sql(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let mut conn = pool.acquire().await.expect("acquire");
        // Bypass the DB CHECK by poking the in-memory cache directly.
        {
            let mut cache = state.entity_type_cache.write().unwrap();
            cache.insert(
                "evil".to_string(),
                epigraph_db::EntityTypeEntry {
                    schema: "public".to_string(),
                    table: Some("claims\"; DROP TABLE claims; --".to_string()),
                    id_column: "id".to_string(),
                    is_optional: false,
                    is_core: false,
                    table_present: true,
                    tenancy_tier: "derived".to_string(),
                },
            );
        }
        let got = entity_exists(&state, &mut conn, Uuid::new_v4(), "evil").await;
        assert!(
            matches!(got, Ok(false)),
            "bad identifier must short-circuit to Ok(false); got {got:?}"
        );
    }

    /// Phase 2 END-TO-END (the money test): a real `syntheses` table + row +
    /// claim; create_edge synthesis→claim returns 201 — it passes BOTH the FK
    /// (synthesis is seeded in entity_types) AND the rewritten trigger's
    /// registry-driven EXISTS arm.
    #[sqlx::test(migrations = "../../migrations")]
    async fn phase2_synthesis_edge_end_to_end(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let claim = seed_claim(&pool, agent_id, "synthesis target claim").await;

        // Create a minimal syntheses table + a row. Do this BEFORE loading the
        // cache so table_present=true is folded in.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS syntheses (id uuid PRIMARY KEY DEFAULT gen_random_uuid())",
        )
        .execute(&pool)
        .await
        .unwrap();
        let synth: Uuid = sqlx::query_scalar(
            "INSERT INTO syntheses (id) VALUES (gen_random_uuid()) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        // Load the cache AFTER syntheses exists.
        let state = test_state(pool.clone()).await;
        let router = edges_router_with_auth(state, auth_ctx(agent_id));

        let body = Body::from(
            serde_json::to_vec(&serde_json::json!({
                "source_id": synth,
                "target_id": claim,
                "source_type": "synthesis",
                "target_type": "claim",
                "relationship": "WAS_DERIVED_FROM",
            }))
            .unwrap(),
        );
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/edges")
                    .header("content-type", "application/json")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::CREATED,
            "synthesis->claim edge must be 201 (FK + trigger both pass)"
        );
    }

    /// Phase 2 FK — SCHEMA-LEVEL. Assert the two registry FKs actually exist and
    /// are validated in the catalog.
    ///
    /// This is the ONLY way to isolate the FK: an edge INSERT of an unregistered
    /// type cannot behaviorally distinguish the FK from the pre-existing
    /// BEFORE-ROW trigger (`trigger_validate_edge_refs`), because Postgres fires
    /// BEFORE-ROW triggers before FK checks and that trigger RAISEs with
    /// `ERRCODE = 'foreign_key_violation'` (also 23503). So a 23503 from an
    /// INSERT proves the TRIGGER, not the FK. We assert the FK at the catalog
    /// level instead: both `edges_source_type_fkey` / `edges_target_type_fkey`
    /// exist with `contype='f'`, `convalidated=true`, referencing
    /// `entity_types`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn phase2_registry_fks_exist_and_validated(pool: PgPool) {
        for fk in ["edges_source_type_fkey", "edges_target_type_fkey"] {
            // pg_constraint.contype is a `"char"`; cast to text so sqlx maps it
            // to String. confrelid -> the referenced table's relname.
            let row: Option<(String, bool, String)> = sqlx::query_as(
                "SELECT c.contype::text, c.convalidated, ft.relname::text \
                 FROM pg_constraint c \
                 JOIN pg_class ft ON ft.oid = c.confrelid \
                 WHERE c.conname = $1",
            )
            .bind(fk)
            .fetch_optional(&pool)
            .await
            .unwrap();
            let (contype, convalidated, reftable) =
                row.unwrap_or_else(|| panic!("FK constraint {fk} must exist"));
            assert_eq!(contype, "f", "{fk} must be a FOREIGN KEY constraint");
            assert!(convalidated, "{fk} must be VALIDATEd");
            assert_eq!(reftable, "entity_types", "{fk} must reference entity_types");
        }
    }

    /// Phase 2 — unregistered types are REJECTED, and registering + creating the
    /// backing row makes the edge insertable.
    ///
    /// NOTE ON ATTRIBUTION: the 23503 on the first INSERT is raised by the
    /// BEFORE-ROW trigger `trigger_validate_edge_refs` (which fires before the
    /// FK), not by the FK itself — see `phase2_registry_fks_exist_and_validated`
    /// for the FK proof. This test proves the end-to-end rejection + the
    /// happy-path after registration.
    #[sqlx::test(migrations = "../../migrations")]
    async fn phase2_unregistered_type_rejected_then_registered_succeeds(pool: PgPool) {
        let agent_id = ensure_system_agent(&pool).await;
        let claim = seed_claim(&pool, agent_id, "fk target").await;

        // Direct INSERT bypassing the app layer: 'widget' is unregistered, so
        // the trigger (and, were it reached, the FK) rejects it with 23503.
        let res = sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'widget', $2, 'claim', 'relates_to')",
        )
        .bind(claim)
        .bind(claim)
        .execute(&pool)
        .await;
        let err = res.expect_err("unregistered source_type must be rejected");
        let code = err
            .as_database_error()
            .and_then(|e| e.code())
            .map(|c| c.to_string());
        assert_eq!(
            code.as_deref(),
            Some("23503"),
            "expected rejection with SQLSTATE 23503"
        );

        // Register the type AND create its backing table + a real row: the
        // trigger existence-checks the ROW (via the registry-driven EXISTS arm),
        // not merely the registration, so a registered type with no row still
        // fails. Mirror the money test.
        sqlx::query("CREATE TABLE widgets (id uuid PRIMARY KEY DEFAULT gen_random_uuid())")
            .execute(&pool)
            .await
            .unwrap();
        let widget: Uuid =
            sqlx::query_scalar("INSERT INTO widgets (id) VALUES (gen_random_uuid()) RETURNING id")
                .fetch_one(&pool)
                .await
                .unwrap();
        sqlx::query(
            "INSERT INTO entity_types (type_name, table_name, is_optional, is_core, tenancy_tier) \
             VALUES ('widget', 'widgets', true, false, 'derived')",
        )
        .execute(&pool)
        .await
        .unwrap();

        // Same INSERT now succeeds: the type is registered (FK satisfied) AND
        // the widgets row exists (trigger EXISTS arm satisfied).
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'widget', $2, 'claim', 'relates_to')",
        )
        .bind(widget)
        .bind(claim)
        .execute(&pool)
        .await
        .expect("edge insert succeeds after registering the type AND creating the row");
    }
}
