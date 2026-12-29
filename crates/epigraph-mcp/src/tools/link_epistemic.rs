//! `link_epistemic` — belief-affecting epistemic edge creation between claims.
//!
//! Counterpart to the generic `POST /api/v1/edges` HTTP route's create→wire
//! path, scoped to claim↔claim epistemic relationships. Unlike the deliberately
//! inert [`link_hierarchical`](super::link_hierarchical) tool (no DS recompute,
//! no event), this tool mirrors `routes/edges.rs::create_edge`: on first
//! creation it builds a Dempster–Shafer mass function from the **source** claim's
//! belief interval and recomputes the **target** claim's combined belief, then
//! emits the `edge.added` durable event.
//!
//! Direction convention: `source -> target` means "source `relationship`
//! target" (a `supports` edge: source is evidence for target, transmitting
//! its belief toward it; it can still lower the target's belief, see the
//! tool description),
//! matching `epigraph_engine::sheaf::restriction_kind_with_profile`.
//!
//! Tight contract:
//! - `properties` may not carry a reserved key
//!   (`epigraph_db::RESERVED_EDGE_PROPERTIES`: the dedup identity, the
//!   supersession act's marker, the ingest's own record): refused with the HTTP
//!   edges route's text (`epigraph_db::reserved_edge_property_refusal`),
//! - both endpoints are existing claims (`source_type`/`target_type` are always
//!   `"claim"`, not caller-controllable),
//! - `relationship` must be one of [`EPISTEMIC_RELATIONSHIPS`] or
//!   [`STRUCTURAL_RELATIONSHIPS`] (lowercase canonical strings; `supersedes`
//!   is intentionally excluded — it has dedicated semantics in
//!   `supersede_claim`). The structural set (`cites`, `qualifies`,
//!   `SAME_MEANING_AS`, `shifted_to`) is kept separate because its members map
//!   to `RestrictionKind::Neutral` by design — belief-wiring already no-ops on
//!   Neutral, so accepting them here just lets citation/provenance links,
//!   scope caveats, identity links and temporal successions be created
//!   MCP-natively without a doomed detour through the raw HTTP edges route.
//!   The legacy `EQUIVALENT_TO` spelling of the identity link (and every other
//!   spelling of `equivalent_to`) is refused by name with
//!   `epigraph_core::edge::relationships::EQUIVALENT_TO_NOT_WRITTEN`, which
//!   names both choices (backlog c64875db).
//! - idempotent on `(source, target, relationship)` — and for the SYMMETRIC
//!   relationships (`contradicts`, `corroborates`, see
//!   [`SYMMETRIC_RELATIONSHIPS`]) on the UNORDERED pair, so filing one in both
//!   directions yields one row rather than two descriptions of one fact. A
//!   re-hit returns the existing edge with `was_created=false` and never
//!   re-creates the durable edge row or re-emits `edge.added`. On a symmetric
//!   re-hit against the reverse direction the response's
//!   `belief_target_claim_id` is the caller's SOURCE, because both the wire and
//!   the belief readback follow the row's stored orientation rather than the
//!   caller's argument order. Belief wiring, however, is NOT gated
//!   on `was_created` alone: a re-hit still attempts the wire, and
//!   `belief_wired=true` on that re-hit exactly when no BBA has ever been
//!   materialized for this edge_id AND the source now has a belief interval
//!   — the "factorless source wakes up later" case (backlog claim
//!   8ef5cf61-7382-43a4-85cb-565d76ba3f06). Once a BBA exists for the edge,
//!   further re-hits are stable no-ops again (`belief_wired=false`).
//!
//! Deferred vs the HTTP route (tracked as follow-ups): 1-hop
//! `propagate_to_dependents` (an HTTP-only concern per the
//! engine comment), and the legacy BP `factors`-table INSERT (a separate
//! subsystem from the CDST recompute that moves belief here).

use rmcp::model::*;

use crate::errors::{db_caller_error, internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::{LinkEpistemicBelief, LinkEpistemicParams, LinkEpistemicResponse};

use epigraph_core::ClaimId;
use epigraph_db::{ClaimRepository, EdgeRepository, MassFunctionRepository};
use epigraph_engine::contradiction_guard::{ContradictionDecision, PartialContradictionRisk};
use epigraph_engine::edge_factor::{
    auto_wire_edge_if_epistemic_with, EdgeFactorOutcome, TargetRefold,
};

/// Allowed epistemic relationship strings — the engine's non-neutral relations
/// **minus `supersedes`**, as lowercase canonical strings (matching the
/// `epigraph-core::relationships` constants and the engine's internal
/// `to_ascii_lowercase`).
///
/// Deliberately NOT validated against `routes/edges.rs::VALID_RELATIONSHIPS`
/// (a broader, mostly structural list). Both accept the case-folded
/// relationships in any ASCII case and store them in this lower-case spelling
/// (`canonical_relationship`, applied before this check). The real invariant
/// (asserted by the coverage-guard test) is that every entry maps to a
/// **non-Neutral** `RestrictionKind`, which is what actually moves belief.
///
/// `supersedes` is excluded on purpose: it has dedicated semantics
/// (`supersede_claim`: scope `claims:write` plus write authority over the
/// claim's owning group, or `claims:admin`, since batch OA1; it flips
/// `is_current=false` + nulls the superseded claim's embedding). Letting any `claims:write` agent write a
/// bare `supersedes` edge here would create an inconsistent state.
pub const EPISTEMIC_RELATIONSHIPS: &[&str] = &[
    "supports",
    "corroborates",
    "elaborates",
    "generalizes",
    "specializes",
    "contradicts",
    "refutes",
];

fn is_epistemic_relationship(s: &str) -> bool {
    EPISTEMIC_RELATIONSHIPS.contains(&s)
}

/// Structural (non-belief-affecting) relations `link_epistemic` also accepts,
/// kept deliberately SEPARATE from `EPISTEMIC_RELATIONSHIPS`.
///
/// Unlike the epistemic set, these are expected to map to
/// `RestrictionKind::Neutral` — a citation/provenance link is not an
/// epistemic claim about the relationship between two nodes, so it must not
/// move belief. Folding `cites` into `EPISTEMIC_RELATIONSHIPS` would break
/// `every_epistemic_relationship_maps_to_non_neutral`'s all-non-Neutral
/// invariant (and its hard count=7 assertion) below, so it gets its own
/// allow-list instead. `auto_wire_edge_if_epistemic` already no-ops safely on
/// `Neutral` relationships (see `epigraph_engine::edge_factor`'s
/// short-circuit), so no changes are needed to the belief-wiring path itself.
///
/// `qualifies` (backlog 99582af7) is a SCOPE CAVEAT: `A qualifies B` says A
/// bounds the conditions under which B applies (a salt regime, a geometry, a
/// population), not whether B is true. Before it existed the only way to wire
/// such a caveat was `contradicts`/`refutes`, which depresses B's belief for a
/// reason that is not about B's truth. It is directional (deliberately absent
/// from [`SYMMETRIC_RELATIONSHIPS`]), lower-case only (the U014 casing
/// ruling), and an optional condition can ride in the edge's `properties`.
/// `get_neighborhood` returns every relationship unfiltered, so a claim's
/// qualifiers already travel with it there.
///
/// `SAME_MEANING_AS` (backlog c64875db; first written as `EQUIVALENT_TO`,
/// backlog f07e9624) is the belief-neutral IDENTITY link: the two claims say
/// the same thing and BOTH stay current. It is stored in that exact upper-case
/// spelling, as the HTTP edges route stores it: the `edges_auto_factor` trigger
/// has no row for it, while it maps `same_as` and the lower-case
/// `equivalent_to` to an `evidential_support` BP factor. `canonical_relationship`
/// folds only the four case-folded relationships, so this spelling reaches the
/// allow-list unchanged. It is directional (absent from
/// [`SYMMETRIC_RELATIONSHIPS`]).
///
/// The legacy `EQUIVALENT_TO` differed from the evidential `equivalent_to`
/// only by case, so it is no longer written: this tool refuses every spelling
/// of `equivalent_to` with `EQUIVALENT_TO_NOT_WRITTEN`, which points at
/// `SAME_MEANING_AS` (here) and at the evidential `equivalent_to` (HTTP
/// `POST /api/v1/edges` only: in this tool it would report
/// `structural_relationship` while the trigger mints a factor). Existing
/// `EQUIVALENT_TO` rows are not modified.
///
/// `shifted_to` (backlog 3e52ecff) is TEMPORAL SUCCESSION: `A shifted_to B`
/// says B's value replaced A's ("the ceiling shifted from 400/s to 900/s" is
/// `400/s -shifted_to-> 900/s`). A later value is not evidence that the earlier
/// one was false, so it moves no belief; what it licenses is a retrieval
/// preference, which `recall` applies by moving the source end below its
/// successor. It is directional and keeps the directional writer: migration
/// 358's `edges_shifted_to_pair_uniq` refuses the reversal as well as a
/// duplicate (the designed `epigraph_db::SHIFTED_TO_PAIR_REFUSAL`, or
/// `PAIR_LINK_REFUSAL` where the caller cannot read the link in the way, which
/// `internal_error` passes through as written).
pub const STRUCTURAL_RELATIONSHIPS: &[&str] = &[
    "cites",
    "qualifies",
    epigraph_core::edge::relationships::SAME_MEANING_AS,
    "shifted_to",
];

fn is_structural_relationship(s: &str) -> bool {
    STRUCTURAL_RELATIONSHIPS.contains(&s)
}

/// The subset of [`EPISTEMIC_RELATIONSHIPS`] that is SEMANTICALLY SYMMETRIC:
/// "A contradicts B" and "B contradicts A" are the same fact about the same
/// pair, as are the two orderings of `corroborates`. Edges for these are
/// deduped in BOTH directions via
/// [`EdgeRepository::create_symmetric_if_absent_oriented`]; everything else
/// keeps the directional `create_if_not_exists` path.
///
/// Why it matters (backlog 9a0bd3e2): `link_epistemic` wrote every
/// relationship through the directional repo, so an agent filing `contradicts`
/// in both orders produced two `edges` rows for one disagreement, and a
/// measure that counts rows read one dispute as two. (The silence alarm's
/// count, `epigraph_db::ConflictDensityRepository`, now counts unordered claim
/// pairs, so it no longer depends on this dedup.)
///
/// The five excluded epistemic relations are genuinely directional and MUST
/// NOT be added here: `supports`, `elaborates`, `generalizes`, `specializes`
/// and `refutes` all assert something about `source` that is false of
/// `target` (A generalizes B is not B generalizes A), and collapsing their
/// orderings would erase real information rather than a duplicate.
///
/// **Casing.** Every writer stores the lower-case spelling
/// (`canonical_relationship`), and the dedup probe matches every stored
/// spelling (`relationship_spellings`), so a `link_epistemic` `corroborates`
/// over a pair holding a legacy matcher-written `CORROBORATES` row is the same
/// edge (backlog 3ce5e00c).
///
/// Re-exported from the shared definition in `epigraph_core` so this tool and
/// the HTTP twin (`POST /api/v1/edges`) cannot drift apart.
pub const SYMMETRIC_RELATIONSHIPS: &[&str] =
    epigraph_core::edge::relationships::SYMMETRIC_CLAIM_RELATIONSHIPS;

/// Membership is ASCII-case-insensitive (the shared helper), but this tool
/// validates against the lower-case `EPISTEMIC_RELATIONSHIPS` first, so only
/// the lower-case spellings ever reach it here: behaviour is unchanged.
fn is_symmetric_relationship(s: &str) -> bool {
    epigraph_core::edge::relationships::is_symmetric_claim_relationship(s)
}

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

/// One `link_epistemic`-family request that passed [`check_link_request`]:
/// both ids parsed, the relationship in its stored spelling and on the
/// allow-list, no self-loop, no reserved property key.
#[derive(Debug, Clone)]
pub struct CheckedLink {
    pub source_id: uuid::Uuid,
    pub target_id: uuid::Uuid,
    /// The stored spelling (`canonical_relationship`), already allow-listed.
    pub relationship: String,
    pub properties: Option<serde_json::Value>,
}

/// THE static checks of an epistemic link, shared by `link_epistemic` and
/// `batch_link_epistemic` (backlog 2ab4d695) so the two tools cannot accept
/// different relationships, spellings or properties. Nothing is read or
/// written: a refusal here is an `invalid_params` with the same text from
/// either tool.
pub fn check_link_request(
    source_claim_id: &str,
    target_claim_id: &str,
    relationship: &str,
    properties: Option<serde_json::Value>,
) -> Result<CheckedLink, McpError> {
    let source_id = parse_uuid(source_claim_id)?;
    // One stored spelling (backlog 3ce5e00c): a case-folded relationship
    // (`supports`, `contradicts`, `corroborates`, `refutes`) is accepted in any
    // ASCII case, as its HTTP twin accepts it, and handled from here on in the
    // lower-case canonical spelling the allow-list below names. Every other
    // relationship is left as sent and still matched exactly.
    let relationship =
        epigraph_core::edge::relationships::canonical_relationship(relationship).to_string();
    let target_id = parse_uuid(target_claim_id)?;

    // The authorship record is the act's alone (backlog 5fb527c4): refused by
    // name and code, in any spelling but the lower-case `authored`, before the
    // allow-list (which does not hold it either) can answer it generically.
    if let Some(reason) = epigraph_db::authored_act_only_refusal(&relationship) {
        return Err(invalid_params(reason));
    }
    // The re-assertion record (ownership spec P4) likewise, in every
    // spelling: only the re-assertion act writes `CORROBORATED`.
    if let Some(reason) = epigraph_db::corroborated_act_only_refusal(&relationship) {
        return Err(invalid_params(reason));
    }

    // Tight allow-list — lowercase canonical epistemic relations, plus the
    // separate structural set (`cites`, `qualifies`, `SAME_MEANING_AS`,
    // `shifted_to`; see STRUCTURAL_RELATIONSHIPS doc comment for why it isn't
    // folded into EPISTEMIC_RELATIONSHIPS).
    if !is_epistemic_relationship(&relationship) && !is_structural_relationship(&relationship) {
        // Every spelling of the equivalence name, by name and with both
        // choices (backlog c64875db), before anything is read or written.
        if relationship.eq_ignore_ascii_case(epigraph_core::edge::relationships::EQUIVALENT_TO) {
            return Err(invalid_params(
                epigraph_core::edge::relationships::EQUIVALENT_TO_NOT_WRITTEN,
            ));
        }
        return Err(invalid_params(format!(
            "invalid relationship '{}'. Valid epistemic types: {}. Valid structural types: {}",
            relationship,
            EPISTEMIC_RELATIONSHIPS.join(", "),
            STRUCTURAL_RELATIONSHIPS.join(", "),
        )));
    }

    // No self-loops — both endpoints are claims so equal UUIDs always loop.
    if source_id == target_id {
        return Err(invalid_params(
            "self-loops are not allowed (source and target are the same claim)",
        ));
    }

    // The keys only an act or the document ingest writes (backlog 3676c459):
    // refused with the HTTP edges route's text before anything is read or
    // written, as `patch_edge` refuses them.
    if let Some(reason) = properties
        .as_ref()
        .and_then(epigraph_db::reserved_edge_property_refusal)
    {
        return Err(invalid_params(reason));
    }

    Ok(CheckedLink {
        source_id,
        target_id,
        relationship,
        properties,
    })
}

/// Whether `relationship` (already through [`check_link_request`]) is one of
/// the symmetric relationships whose two orderings are one edge.
pub fn is_symmetric_link(relationship: &str) -> bool {
    is_symmetric_relationship(relationship)
}

/// EPIGRAPH_CONTRADICT_COMPOUND_GUARD (backlog b4c2fc2f): a `contradicts` /
/// `refutes` edge onto a target whose text asserts several things and that
/// nobody has decomposed would dispute all of them at once. Decided after
/// the not-found checks (on the text this caller could read, so it answers
/// nothing about a hidden claim) and before any write. `refuse` refuses with
/// nothing written; `warn` returns the risk, which the caller reports and,
/// once the edge commits, logs.
pub(crate) async fn screen_compound_target(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    link: &CheckedLink,
    target_content: &str,
    writer: &'static str,
    actor_id: uuid::Uuid,
) -> Result<Option<PartialContradictionRisk>, McpError> {
    match epigraph_engine::contradiction_guard::decide(
        conn,
        &link.relationship,
        link.target_id,
        target_content,
        server.contradict_compound_guard,
        writer,
        Some(actor_id),
    )
    .await
    .map_err(internal_error)?
    {
        ContradictionDecision::Unaffected => Ok(None),
        ContradictionDecision::Warn(risk) => Ok(Some(risk)),
        ContradictionDecision::Refuse(risk) => Err(McpError {
            code: rmcp::model::ErrorCode::INVALID_PARAMS,
            message: std::borrow::Cow::from(risk.refusal(link.target_id)),
            data: Some(risk.refusal_data(link.target_id)),
        }),
    }
}

/// Take the words out of the properties of a link to a sealed claim, before
/// [`upsert_link_edge`] stores and [`record_link_edge`] records them; what the
/// answer then says when it wrote the link.
pub(crate) async fn withhold_link_words(
    conn: &mut sqlx::PgConnection,
    link: &mut CheckedLink,
) -> Result<Option<&'static str>, McpError> {
    let ends = [(link.source_id, "claim"), (link.target_id, "claim")];
    let withheld = epigraph_db::withhold_link_words_conn(conn, ends, link.properties.as_mut())
        .await
        .map_err(internal_error)?;
    Ok(withheld.then_some(epigraph_db::PROPERTIES_WITHHELD_NOTICE))
}

/// The edge row a link landed on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UpsertedLink {
    pub edge_id: uuid::Uuid,
    pub was_created: bool,
    /// The endpoints AS STORED on the surviving row. They differ from the
    /// caller's `(source, target)` in exactly one case — a symmetric dedup
    /// hit against the reverse direction — and the belief wiring must follow
    /// the row, not the caller: the BBA is keyed on `edge_id`, so
    /// materializing the caller's direction onto a row recording the opposite
    /// one would attach a factor the row does not describe.
    pub wire_source: uuid::Uuid,
    pub wire_target: uuid::Uuid,
}

/// Write (or find) the edge of one checked link on the caller's transaction.
///
/// Symmetric relationships (`contradicts`, `corroborates`) dedup in BOTH
/// directions, so the two call orders collapse to ONE row; everything else
/// keeps the directional `(source, target, relationship)` idempotency.
/// See `SYMMETRIC_RELATIONSHIPS`.
///
/// Either arm attests the edge it INSERTS with this server's key
/// (R-49/R-50); a dedup hit returns the existing edge unchanged.
///
/// A link from a public claim whose owning group the caller does not write
/// for is the database's `LNK01`, a denial (`db_caller_error`).
pub(crate) async fn upsert_link_edge(
    conn: &mut sqlx::PgConnection,
    edge_key: epigraph_db::repos::EdgeSigningKey<'_>,
    link: &CheckedLink,
) -> Result<UpsertedLink, McpError> {
    let edge_key = Some(edge_key);
    if is_symmetric_relationship(&link.relationship) {
        let upsert = EdgeRepository::create_symmetric_if_absent_oriented_signed_conn(
            conn,
            edge_key,
            link.source_id,
            link.target_id,
            &link.relationship,
            link.properties.clone().unwrap_or(serde_json::json!({})),
        )
        .await
        .map_err(db_caller_error)?;
        Ok(UpsertedLink {
            edge_id: upsert.edge_id,
            was_created: upsert.was_created,
            wire_source: upsert.source_id,
            wire_target: upsert.target_id,
        })
    } else {
        let (edge_row, was_created) = EdgeRepository::create_if_not_exists_signed_conn(
            conn,
            edge_key,
            link.source_id,
            "claim",
            link.target_id,
            "claim",
            &link.relationship,
            link.properties.clone(),
            None,
            None,
        )
        .await
        .map_err(db_caller_error)?;
        Ok(UpsertedLink {
            edge_id: edge_row.id,
            was_created,
            wire_source: link.source_id,
            wire_target: link.target_id,
        })
    }
}

/// What the belief wiring of one link did.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LinkWire {
    pub belief_wired: bool,
    /// Why `belief_wired` is false; `None` when it is true.
    pub reason: Option<&'static str>,
    /// Under [`TargetRefold::Deferred`]: the wire stored a BBA the target's
    /// cache must still be refolded over, which the caller owes before COMMIT.
    pub refold_due: bool,
}

/// Wire one link's edge into the target's belief, best-effort, inside a
/// SAVEPOINT of the caller's transaction.
///
/// Belief wiring fires whenever no BBA has ever been materialized for this
/// edge yet — NOT simply on first creation. An edge can be written durably
/// while its source is "factorless" (no belief interval); if the source
/// later acquires belief and the SAME edge is re-asserted, `was_created`
/// is `false` on that call but the wake-up must still fire (backlog claim
/// 8ef5cf61-7382-43a4-85cb-565d76ba3f06). `auto_wire_edge_if_epistemic`
/// itself resolves the "already wired?" check (via
/// `MassFunctionRepository::exists_for_edge`) and is a no-op once a
/// BBA exists for this edge_id, so it's safe to attempt on every call.
///
/// The BBA is attributed to the SOURCE claim's agent_id ("A's author asserts
/// A SUPPORTS B"), NOT the caller — exactly as the HTTP wrapper
/// `trigger_edge_ds_recomputation` does. Resolved here via a runtime query
/// (no `query!` macro → zero .sqlx offline-data churn).
///
/// THE BELIEF WIRING STAYS BEST-EFFORT, and it does so inside a SAVEPOINT, not
/// by swallowing an error in this transaction. `claim_frames` and
/// `mass_functions` take their tenancy from the TARGET claim, so an epistemic
/// edge into a claim this agent's group cannot write is refused at the wiring.
/// Unsavepointed, that refusal would abort the edge's transaction and turn
/// COMMIT into a silent ROLLBACK. The savepoint is committed only when a BBA
/// was actually materialized (`Wired`) and rolled back on every other
/// outcome, so `belief_wired` and the committed state cannot disagree.
pub(crate) async fn wire_link_belief(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    edge: &UpsertedLink,
    relationship: &str,
    refold: TargetRefold,
) -> Result<LinkWire, McpError> {
    use sqlx::Acquire as _;
    let UpsertedLink {
        edge_id,
        was_created,
        wire_source,
        wire_target,
    } = *edge;
    // Overwritten below when the wire is attempted. It stays this when the
    // source's author cannot be resolved and the wire is skipped. Defensive:
    // `claims.agent_id` is NOT NULL and both endpoints were viewer-checked
    // by the caller, so the visibility-spliced author read finds no row only
    // when the source is removed or hidden concurrently.
    let mut wire = LinkWire {
        belief_wired: false,
        reason: Some("source_author_unresolved"),
        refold_due: false,
    };
    let source_agent_id: Option<uuid::Uuid> = {
        // PR-09: an authorship oracle over a uuid that derives from caller
        // input — it names the `agents.id` behind any claim. Filtered rather
        // than exempted; `fetch_optional` already handles "no row", so an
        // invisible source simply skips the best-effort belief recompute.
        //
        // Bound on `wire_source`, NOT the caller's `source_id`: after a
        // symmetric dedup hit the surviving row records the reverse
        // orientation, and the BBA is keyed on that row's `edge_id`. Attributing
        // it to the caller's direction would name an author the row does not
        // describe. Both endpoints were viewer-checked by the caller, so
        // following the row cannot widen what this read can see.
        let sql = viewer.splice(
            "SELECT c.agent_id FROM claims c \
                 WHERE c.id = $1 /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_scalar(&sql).bind(wire_source);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_optional(&mut *conn).await.map_err(internal_error)?
    };

    let Some(agent_id) = source_agent_id else {
        return Ok(wire);
    };
    // Best-effort: a wiring error must not lose the durable edge.
    // `belief_wired` is true ONLY when the engine actually materialized
    // a BBA (`Wired`). The other outcomes (SourceFactorless / Vacuous /
    // NonEpistemic / already-wired / None-on-error) move no belief, so we
    // honestly report `belief_wired=false`.
    //
    // The wiring writes `claim_frames`, `mass_functions` and an
    // `UPDATE claims` on the TARGET. Those tables are CLAIM-DERIVED, so
    // migration 074/070 fill their tenancy from the TARGET claim and the
    // `WITH CHECK` asks about the target's group, not the caller's and not
    // the source author's (which is what the BBA is ATTRIBUTED to, a
    // different question). An epistemic edge into another group's claim
    // therefore moves no belief. `tools/ds.rs` and `tools/claims.rs`
    // (`update_with_evidence`) carry the same residual, and
    // `epigraph-db/tests/tool_write_tables_require_a_stamp.rs` pins the pair.
    //
    // Backlog 0a996437: `auto_wire_edge_if_epistemic` answers `None` for
    // three different reasons (edge out of force, edge already wired, a
    // refused or failed wiring). Read the first two here, in the engine's
    // own order and with its `was_created` short-cut, under a savepoint
    // that is rolled back, so `belief_wired_reason` can name them. A failed
    // read leaves both unknown, which reports `refused_or_failed`.
    // `edge_retracted` is defensive: the edge was just looked up or written
    // in force on this transaction, so it reads false only under a
    // concurrent retraction. Under READ COMMITTED a concurrent wire of the
    // same edge between this probe and the engine's read reports
    // `refused_or_failed` rather than `already_wired` (cosmetic).
    let (in_force, already_wired) = {
        let mut probe = (&mut *conn).begin().await.map_err(internal_error)?;
        let in_force = EdgeRepository::is_in_force(&mut *probe, edge_id).await.ok();
        let already_wired = if was_created {
            Some(false)
        } else {
            match MassFunctionRepository::exists_for_edge(&mut *probe, viewer, edge_id).await {
                // The fact is wired on another edge that states it.
                Ok(false) => {
                    EdgeRepository::counted_repeat_locked_conn(&mut probe, viewer, edge_id)
                        .await
                        .ok()
                        .map(|repeat| repeat.is_some())
                }
                own => own.ok(),
            }
        };
        probe.rollback().await.map_err(internal_error)?;
        (in_force, already_wired)
    };
    let mut sp = (&mut *conn).begin().await.map_err(internal_error)?;
    let outcome = auto_wire_edge_if_epistemic_with(
        &mut sp,
        viewer,
        was_created,
        edge_id,
        wire_source,
        "claim",
        wire_target,
        "claim",
        relationship,
        agent_id,
        refold,
        None,
    )
    .await;
    // Release the savepoint only when a BBA was actually materialized. On
    // every other outcome it is rolled back, so a partial wiring is never
    // left behind and the `Wired` verdict and the committed state cannot
    // disagree.
    if matches!(outcome, Some(w) if w.outcome == EdgeFactorOutcome::Wired) {
        sp.commit().await.map_err(internal_error)?;
        wire.belief_wired = true;
    } else {
        sp.rollback().await.map_err(internal_error)?;
    }
    wire.refold_due = outcome.is_some_and(|w| w.refold_due);
    wire.reason = match outcome.map(|w| w.outcome) {
        Some(EdgeFactorOutcome::Wired) => None,
        Some(EdgeFactorOutcome::SourceFactorless) => Some("source_has_no_belief"),
        Some(EdgeFactorOutcome::NonEpistemic) => Some("structural_relationship"),
        Some(EdgeFactorOutcome::Vacuous) => Some("vacuous_source_mass"),
        Some(EdgeFactorOutcome::Candidate) => Some("candidate_not_committed"),
        Some(EdgeFactorOutcome::NotInForce) => Some("edge_retracted"),
        None if in_force == Some(false) => Some("edge_retracted"),
        None if already_wired == Some(true) => Some("already_wired"),
        None => Some("refused_or_failed"),
    };
    Ok(wire)
}

/// Record a NEWLY CREATED link edge on the caller's transaction: the durable
/// `edge.added` event and the edge's `provenance_log` row, as
/// `POST /api/v1/edges` records one (`epigraph_db::WriteRecord`, backlog
/// 49efaec1). Each is SAVEPOINT-wrapped there, so a refused one cannot abort
/// the edge, and both share the edge's fate: an edge that was rolled back
/// leaves neither. `recorded` is the write's author, with the caller's token
/// when there is one (no token over stdio, hence no `provenance_log` row).
/// Scoped to genuine creation only: a re-assertion of an existing edge
/// (including a wake-up wire) must not record a second creation.
pub(crate) async fn record_link_edge(
    conn: &mut sqlx::PgConnection,
    recorded: &epigraph_db::WriteActor<'_>,
    edge: &UpsertedLink,
    link: &CheckedLink,
) {
    if !edge.was_created {
        return;
    }
    let row = epigraph_db::EdgeRow {
        id: edge.edge_id,
        source_id: edge.wire_source,
        source_type: "claim".to_string(),
        target_id: edge.wire_target,
        target_type: "claim".to_string(),
        relationship: link.relationship.clone(),
        properties: link.properties.clone().unwrap_or(serde_json::json!({})),
        valid_from: None,
        valid_to: None,
    };
    epigraph_db::WriteRecord::edge_created(conn, recorded, &row).await;
}

/// Best-effort readback of a claim's cached DS columns — the ones the
/// recompute wrote (belief / plausibility / pignistic_prob). NOT the unframed
/// `belief_query::get_belief`, which reads `truth_value` and so would NOT
/// reflect the wire.
///
/// Inside the transaction, before COMMIT, and under a SAVEPOINT because the
/// failure is swallowed: this read sees exactly what the wiring wrote, and a
/// failed read cannot abort the edge.
pub(crate) async fn read_target_belief(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: uuid::Uuid,
) -> Result<Option<LinkEpistemicBelief>, McpError> {
    use sqlx::Acquire as _;
    let mut sp = (&mut *conn).begin().await.map_err(internal_error)?;
    let read =
        ClaimRepository::get_belief_columns(&mut *sp, viewer, ClaimId::from_uuid(claim_id)).await;
    sp.rollback().await.map_err(internal_error)?;
    Ok(match read {
        Ok(Some(cols)) => match (cols.belief, cols.plausibility, cols.pignistic_prob) {
            (Some(belief), Some(plausibility), Some(pignistic_prob)) => Some(LinkEpistemicBelief {
                belief,
                plausibility,
                pignistic_prob,
            }),
            // Claim with no BBA yet → NULL DS columns → belief not reportable.
            _ => None,
        },
        // Missing row: belief not reportable.
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(
                target = %claim_id,
                error = ?e,
                "link_epistemic: target belief readback failed (non-fatal)"
            );
            None
        }
    })
}

pub async fn link_epistemic(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: LinkEpistemicParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    do_link_epistemic(server, viewer, params, auth).await
}

/// Core logic factored out so integration tests can call it directly without
/// round-tripping through the rmcp dispatch layer (mirrors
/// `do_link_hierarchical`).
pub async fn do_link_epistemic(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: LinkEpistemicParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let mut link = check_link_request(
        &params.source_claim_id,
        &params.target_claim_id,
        &params.relationship,
        params.properties,
    )?;
    let (source_id, target_id) = (link.source_id, link.target_id);

    // ONE TRANSACTION, STAMPED FROM THE WRITE IDENTITY (the caller over HTTP, the server's own agent on stdio; batch H-b D1). The existence
    // reads, the edge, the belief wiring, the `edge.added` event and the belief
    // readback all run on it, and it commits once.
    //
    // It used to be three units: the edge INSERT on the unstamped pool, the
    // belief wiring on its own stamped transaction, and the event on the pool
    // again. The edge on the unstamped pool was admitted only when world-owned
    // (two PUBLIC endpoints, which 070's BEFORE trigger makes world-owned). An
    // edge touching a group-private claim is owned by that claim's group and was
    // refused on a cleanly-migrated schema. Production admitted it only through
    // the orphan `edges_privacy` policy that R3 drops. The existence reads on the
    // pool could not see a group-private endpoint at all, so that population never
    // reached the INSERT. Both halves move.
    //
    // THE STAMP IS THE WRITE IDENTITY's (`EpiGraphMcpFull::write_identity`), as for every other MCP write. An
    // endpoint in another agent's private group is refused loudly by the edge's
    // WITH CHECK, or for a co-owned edge by RETURNING's intersection read, and
    // nothing is written. Whether a caller should carry write authority into a
    // group this process cannot write is the cross-agent ownership question
    // (#374), not a stamping one.
    let actor = server.write_identity(auth, viewer).await?;
    let actor_id = actor.agent_id();
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, actor, "link_epistemic").await?;

    // Verify both claims exist via the repo layer (SQL stays in epigraph-db).
    // Disambiguate which side is missing.
    if ClaimRepository::get_by_id(&mut *tx, viewer, ClaimId::from_uuid(source_id))
        .await
        .map_err(internal_error)?
        .is_none()
    {
        return Err(invalid_params(format!(
            "source_claim_id {source_id} not found"
        )));
    }
    let Some(target_claim) =
        ClaimRepository::get_by_id(&mut *tx, viewer, ClaimId::from_uuid(target_id))
            .await
            .map_err(internal_error)?
    else {
        return Err(invalid_params(format!(
            "target_claim_id {target_id} not found"
        )));
    };

    let partial_contradiction_risk = screen_compound_target(
        server,
        &mut tx,
        &link,
        &target_claim.content,
        "link_epistemic",
        actor_id,
    )
    .await?;

    let withheld = withhold_link_words(&mut tx, &mut link).await?;
    let edge_key = server.edge_signing_key().await?;
    let edge = upsert_link_edge(&mut tx, edge_key, &link).await?;
    let wire = wire_link_belief(
        &mut tx,
        viewer,
        &edge,
        &link.relationship,
        TargetRefold::Immediate,
    )
    .await?;
    let recorded = crate::write_identity::write_actor(Some(actor_id), auth);
    record_link_edge(&mut tx, &recorded, &edge, &link).await;

    // Keyed on `wire_target`, the claim the recompute actually touched, which
    // on a reverse symmetric dedup hit is the caller's SOURCE. The response
    // echoes it as `belief_target_claim_id` so the caller never has to guess
    // which claim the interval belongs to.
    let target_belief = read_target_belief(&mut tx, viewer, edge.wire_target).await?;

    // Migration 120 (D8): a re-assertion of another writer's edge returns THEIR
    // edge, which this session can neither patch, retract nor delete. Say so.
    let owned_by_caller = EdgeRepository::owned_by_session(&mut *tx, edge.edge_id)
        .await
        .map_err(internal_error)?;

    tx.commit().await.map_err(internal_error)?;
    // The edge has landed: only now does it count in the guard's journal.
    if let Some(risk) = &partial_contradiction_risk {
        risk.log_accepted("link_epistemic", Some(actor_id));
    }

    success_json(&LinkEpistemicResponse {
        edge_id: edge.edge_id.to_string(),
        was_created: edge.was_created,
        owned_by_caller,
        relationship: link.relationship,
        belief_wired: wire.belief_wired,
        belief_wired_reason: wire.reason,
        belief_target_claim_id: edge.wire_target.to_string(),
        target_belief,
        partial_contradiction_risk,
        properties_withheld: withheld.filter(|_| edge.was_created),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_engine::sheaf::{
        restriction_kind_with_profile, RestrictionKind, RestrictionProfile,
    };

    /// Coverage guard (the most important test): EVERY exposed epistemic
    /// relationship must map to a NON-Neutral `RestrictionKind` under the
    /// default scientific profile — otherwise the tool would advertise a
    /// belief-affecting edge that is actually inert. Also catches drift if the
    /// engine's `restriction_kind_with_profile` mapping changes.
    ///
    /// We assert the engine mapping ONLY (not membership in
    /// `routes/edges.rs::VALID_RELATIONSHIPS`): that HTTP whitelist is
    /// UPPER-CASE and case-sensitive, so a membership check would spuriously
    /// fail on our lowercase canonical strings. The engine mapping is the real
    /// invariant that governs belief.
    #[test]
    fn every_epistemic_relationship_maps_to_non_neutral() {
        let profile = RestrictionProfile::scientific();
        for rel in EPISTEMIC_RELATIONSHIPS {
            let kind = restriction_kind_with_profile(rel, &profile);
            assert!(
                !matches!(kind, RestrictionKind::Neutral),
                "epistemic relationship '{rel}' maps to RestrictionKind::Neutral \
                 (inert) — it would not move belief; remove it from \
                 EPISTEMIC_RELATIONSHIPS or fix the engine mapping. Got: {kind:?}"
            );
        }
    }

    /// Every relation the tool writes as epistemic is a belief mover in the
    /// relation registry (backlog 0bd0d926). A subset, not equality: the
    /// registry also moves belief over `informs` and `frame_validates`,
    /// which other writers create.
    #[test]
    fn every_epistemic_relation_is_a_registered_belief_mover() {
        let movers: Vec<&str> = epigraph_core::relation_registry::belief_moving().collect();
        for rel in EPISTEMIC_RELATIONSHIPS {
            assert!(
                movers.contains(rel),
                "'{rel}' is written as epistemic but the registry does not move belief over it"
            );
        }
    }

    /// The mirror of the guard above, for the whole structural set:
    /// `link_epistemic` advertises every `STRUCTURAL_RELATIONSHIPS` member as
    /// moving no belief, and `auto_wire_edge_if_epistemic` only no-ops on
    /// `Neutral`. A structural entry the engine maps to `Positive` or
    /// `Negative` would be advertised as inert and still wire belief.
    #[test]
    fn every_structural_relationship_maps_to_neutral() {
        let profile = RestrictionProfile::scientific();
        for rel in STRUCTURAL_RELATIONSHIPS {
            let kind = restriction_kind_with_profile(rel, &profile);
            assert!(
                matches!(kind, RestrictionKind::Neutral),
                "structural relationship '{rel}' maps to {kind:?}, not Neutral — it would \
                 move belief while link_epistemic advertises it as belief-neutral"
            );
        }
    }

    /// `cites` is a citation/provenance link, not an epistemic claim about the
    /// relationship between two nodes — it is DELIBERATELY `Neutral` (does not
    /// move belief). This is the mirror image of the coverage guard above:
    /// `cites` must NOT be added to `EPISTEMIC_RELATIONSHIPS` (that would break
    /// `every_epistemic_relationship_maps_to_non_neutral`'s all-non-Neutral
    /// invariant and its hard count=7 assertion), but `link_epistemic` must
    /// still accept it via the separate `STRUCTURAL_RELATIONSHIPS` allow-list
    /// so the conflict-resolution workflow's cites-edge pinning step can run
    /// MCP-natively (backlog 47afad2e).
    #[test]
    fn cites_is_structural_and_maps_to_neutral() {
        let profile = RestrictionProfile::scientific();
        assert!(
            is_structural_relationship("cites"),
            "'cites' must be accepted via STRUCTURAL_RELATIONSHIPS"
        );
        assert!(
            !is_epistemic_relationship("cites"),
            "'cites' must NOT be in EPISTEMIC_RELATIONSHIPS (it is Neutral by design, which \
             would break the all-non-Neutral coverage guard)"
        );
        assert!(
            matches!(
                restriction_kind_with_profile("cites", &profile),
                RestrictionKind::Neutral
            ),
            "'cites' must map to RestrictionKind::Neutral — a citation link is not an \
             epistemic claim and must not move belief"
        );
    }

    /// `qualifies` is a SCOPE CAVEAT ("A bounds the conditions under which B
    /// applies"), not a verdict on B's truth (backlog 99582af7). It is accepted
    /// through the structural, belief-neutral set — never the epistemic one, or
    /// a caveat would be wired like a refutation. It is directional (it is not
    /// in the symmetric set) and lower-case only, per the U014 casing ruling.
    #[test]
    fn qualifies_is_structural_directional_and_maps_to_neutral() {
        let profile = RestrictionProfile::scientific();
        assert!(
            is_structural_relationship("qualifies"),
            "'qualifies' must be accepted via STRUCTURAL_RELATIONSHIPS"
        );
        assert!(
            !is_epistemic_relationship("qualifies"),
            "'qualifies' must NOT be in EPISTEMIC_RELATIONSHIPS (it moves no belief)"
        );
        assert!(
            matches!(
                restriction_kind_with_profile("qualifies", &profile),
                RestrictionKind::Neutral
            ),
            "'qualifies' must map to RestrictionKind::Neutral — a scope caveat must not move belief"
        );
        assert!(
            !is_symmetric_relationship("qualifies"),
            "'A qualifies B' is not 'B qualifies A'"
        );
        assert!(
            !is_structural_relationship("QUALIFIES"),
            "lower-case canonical spelling only"
        );
    }

    /// `shifted_to` is TEMPORAL SUCCESSION (backlog 3e52ecff): the source held
    /// earlier, the target holds now. It is accepted through the structural,
    /// belief-neutral set, never the epistemic one, or a later value would be
    /// wired as a refutation of a correct earlier one. It is directional (not
    /// symmetric: the reversal is its temporal contradiction, which migration
    /// 358's pair index refuses), lower-case only, and every merge path treats
    /// its pair as unique (`epigraph_db::PAIR_UNIQUE_RELATIONSHIPS`).
    #[test]
    fn shifted_to_is_structural_directional_and_maps_to_neutral() {
        let profile = RestrictionProfile::scientific();
        assert!(
            is_structural_relationship("shifted_to"),
            "'shifted_to' must be accepted via STRUCTURAL_RELATIONSHIPS"
        );
        assert!(
            !is_epistemic_relationship("shifted_to"),
            "'shifted_to' must NOT be in EPISTEMIC_RELATIONSHIPS (it moves no belief)"
        );
        assert!(
            matches!(
                restriction_kind_with_profile("shifted_to", &profile),
                RestrictionKind::Neutral
            ),
            "'shifted_to' must map to RestrictionKind::Neutral"
        );
        assert!(
            !is_symmetric_relationship("shifted_to"),
            "'A shifted_to B' is not 'B shifted_to A'"
        );
        assert!(
            !is_structural_relationship("SHIFTED_TO"),
            "lower-case canonical spelling only"
        );
        assert!(epigraph_db::PAIR_UNIQUE_RELATIONSHIPS.contains(&"shifted_to"));
    }

    /// `SAME_MEANING_AS` is the belief-neutral IDENTITY link (backlog
    /// c64875db): accepted through the structural set, never the epistemic
    /// one, directional, and in its one upper-case spelling. No spelling of
    /// `equivalent_to` is accepted here: the legacy upper-case one is refused
    /// by name, and the lower-case evidential one belongs to the HTTP route.
    #[test]
    fn same_meaning_as_is_structural_directional_and_maps_to_neutral() {
        let profile = RestrictionProfile::scientific();
        assert!(
            is_structural_relationship("SAME_MEANING_AS"),
            "'SAME_MEANING_AS' must be accepted via STRUCTURAL_RELATIONSHIPS"
        );
        assert!(!is_epistemic_relationship("SAME_MEANING_AS"));
        assert!(
            matches!(
                restriction_kind_with_profile("SAME_MEANING_AS", &profile),
                RestrictionKind::Neutral
            ),
            "'SAME_MEANING_AS' must map to RestrictionKind::Neutral"
        );
        assert!(
            !is_symmetric_relationship("SAME_MEANING_AS"),
            "'A SAME_MEANING_AS B' is written as its own directional edge"
        );
        for other in ["same_meaning_as", "Same_Meaning_As"] {
            assert!(!is_structural_relationship(other), "one spelling: {other}");
        }
        for equivalence in ["EQUIVALENT_TO", "equivalent_to", "Equivalent_To"] {
            assert!(
                !is_structural_relationship(equivalence) && !is_epistemic_relationship(equivalence),
                "'{equivalence}' must not be accepted by link_epistemic"
            );
        }
    }

    /// Pin the polarity split from the spec §4 table: the five positive
    /// relationships strengthen the target (`Positive`), the two negative ones
    /// weaken it (`Negative`). This catches an accidental sign flip in the
    /// engine mapping that the bare non-Neutral guard would miss.
    #[test]
    fn epistemic_relationship_polarities_match_spec() {
        let profile = RestrictionProfile::scientific();
        for rel in [
            "supports",
            "corroborates",
            "elaborates",
            "generalizes",
            "specializes",
        ] {
            assert!(
                matches!(
                    restriction_kind_with_profile(rel, &profile),
                    RestrictionKind::Positive(_)
                ),
                "'{rel}' must be a Positive (strengthening) restriction"
            );
        }
        for rel in ["contradicts", "refutes"] {
            assert!(
                matches!(
                    restriction_kind_with_profile(rel, &profile),
                    RestrictionKind::Negative(_)
                ),
                "'{rel}' must be a Negative (weakening) restriction"
            );
        }
    }

    /// The 7-entry set is exactly the documented surface: no `supersedes`, no
    /// structural relationships, no duplicates.
    #[test]
    fn epistemic_set_is_the_documented_seven() {
        assert_eq!(
            EPISTEMIC_RELATIONSHIPS.len(),
            7,
            "EPISTEMIC_RELATIONSHIPS must be exactly the 7 documented relations"
        );
        assert!(
            !is_epistemic_relationship("supersedes"),
            "supersedes must NOT be exposed — it belongs to supersede_claim"
        );
        for structural in ["decomposes_to", "section_follows", "continues_argument"] {
            assert!(
                !is_epistemic_relationship(structural),
                "structural relationship '{structural}' must not be in the epistemic set"
            );
        }
        assert!(!is_epistemic_relationship("relates_to"));
        assert!(!is_epistemic_relationship(""));
        assert!(
            !is_epistemic_relationship("SUPPORTS"),
            "matcher is case-sensitive on the lowercase canonical form"
        );
    }
}
