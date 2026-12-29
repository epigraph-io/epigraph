//! Edge repository for LPG-style relationships

use crate::errors::DbError;
use crate::repos::candidate_state::write_sees_sql;
use crate::repos::claim::ClaimRepository;
use crate::repos::edge_signature::{
    insert_attested_conn, new_attestation, EdgeSigningKey, SymmetricGuard,
};
use crate::repos::group_membership::{Control, ControlVerb, GroupMembershipRepository};
use epigraph_core::edge::relationships::{
    canonical_relationship, is_symmetric_claim_relationship, relationship_spellings,
};
use sqlx::postgres::PgArguments;
use sqlx::types::Json;
use sqlx::{Arguments, PgPool};
use std::collections::{BTreeMap, HashMap, HashSet};
use tracing::instrument;
use uuid::Uuid;

/// Canonical epistemic relationship types — claim-to-claim edges that carry
/// evidentiary weight and participate in belief propagation / sheaf
/// consistency. Mirrors `EPISTEMIC_RELATIONSHIPS` in
/// `epigraph-mcp::tools::link_epistemic` (the edge-writer's allowlist);
/// `supersedes` is intentionally excluded there and here — it has dedicated
/// semantics in `supersede_claim`, not `link_epistemic`.
///
/// Kept here (the lower `epigraph-db` layer) so DB-layer batch queries like
/// [`crate::repos::claim::ClaimRepository::in_epistemic_degree_batch`] don't
/// need to depend upward on `epigraph-mcp` for the list.
/// Edge property that marks an edge of an epistemic relationship as moving
/// no belief. An edge whose `properties` hold `"moves_belief": false` is still
/// a navigable, typed link, but the belief readers skip it (the factor
/// backfill's edge selection and the sheaf's edge reads). Written today only
/// by an abstract consolidation's `generalizes` edges, whose abstraction takes
/// its default confidence from the very sources the edge points at.
pub const MOVES_BELIEF_PROPERTY: &str = "moves_belief";

/// SQL predicate, for an edge aliased `e`, that keeps every edge except one
/// marked with `"moves_belief": false` ([`MOVES_BELIEF_PROPERTY`]). A NULL or
/// absent property keeps the edge.
pub const EDGE_MOVES_BELIEF_SQL: &str = "(e.properties->>'moves_belief') IS DISTINCT FROM 'false'";

pub const EPISTEMIC_RELATIONSHIPS: &[&str] = &[
    "supports",
    "corroborates",
    "elaborates",
    "generalizes",
    "specializes",
    "contradicts",
    "refutes",
];

/// The subset of [`EPISTEMIC_RELATIONSHIPS`] with NEGATIVE polarity: they
/// transmit the source's belief AGAINST the target.
///
/// Every other member of that list transmits it toward the target; these two
/// are the only ones that argue against it. (For a positive edge polarity is
/// not a guarantee of direction: it also carries the source's disbelief and
/// open-world mass, so it can lower the target's belief. These two are mutual
/// exclusion: only the source's belief transfers, as disbelief in the target,
/// so they never put mass on the target being true; drain U075.) The distinction is not cosmetic — it decides what
/// may be re-pointed when a claim is replaced. A `refutes`/`contradicts` edge
/// is an assertion about a *specific pair of contents* ("this text refutes
/// THAT text"), so re-pointing either endpoint at a different text silently
/// re-asserts something nobody checked, and the direction of the error is
/// always suppression: `ClaimRepository::dispute_batch` turns these two
/// relationships (and only these two) into `is_contested`, which
/// `recall(exclude_contested: true)` uses to drop results.
///
/// Consumed by [`crate::repos::claim::ClaimRepository::supersede`]; kept here
/// next to `EPISTEMIC_RELATIONSHIPS` so the two sets cannot drift, and bound
/// into the SQL rather than inlined so adding a third weakening relationship
/// above automatically covers the supersede path.
pub const WEAKENING_RELATIONSHIPS: &[&str] = &["contradicts", "refutes"];

/// Relationships whose uniqueness the SCHEMA enforces DIRECTION-AGNOSTICALLY
/// on in-force claim/claim edges, through a partial unique index keyed on
/// `(LEAST(source_id, target_id), GREATEST(source_id, target_id))`:
///
/// - `alternative_of`: [`ALTERNATIVE_OF_PAIR_INDEX`] (migration 042,
///   narrowed to in-force rows by 091; it has no endpoint-type conjunct, so
///   it also covers a non-claim pair);
/// - `shifted_to`: [`SHIFTED_TO_PAIR_INDEX`] (migration 358, claim/claim
///   in-force rows only, which is exactly the set the merge paths re-point).
///
/// What a relation MEANS is a different question. `alternative_of` is
/// symmetric; `shifted_to` (temporal succession: the source held earlier, the
/// target holds now) is DIRECTIONAL, and its pair index enforces ANTI-symmetry:
/// `A shifted_to B` plus `B shifted_to A` is a contradiction, not two facts.
/// Both still share the `(LEAST, GREATEST)` key, so both make the same demand
/// of any code that re-points edges, which is the reason this list exists.
///
/// `ClaimRepository::mark_duplicate` (its repair) and
/// `ClaimRepository::consolidate` move a retired claim's edges onto a
/// survivor. Their ordinary dedup recognises same-`(source, target,
/// relationship)` triples only, so it misses two edges of OPPOSITE orientation
/// joining the merge's endpoints to one third claim. Re-pointing one of them
/// then lands on an occupied pair key, trips the index and rolls the whole
/// transaction back before `is_current` flips (backlog 2905150e / issue #286).
/// Both sites read this list rather than naming a relationship, so a new index
/// of this shape is one entry here.
///
/// Not every `(LEAST, GREATEST)` index over `edges` is listed, on purpose:
/// - `edges_related_to_symmetric_uniq` (353) covers workflow/workflow edges
///   only, and neither merge path re-points a non-claim endpoint;
/// - `edges_symmetric_relationship_uniq` (090/175) covers only the
///   cross-source matcher's `corroborates` / `contradicts` rows (its predicate
///   reads `properties->>'source'`), so listing those relationships here would
///   dedup every operator-written `contradicts` pair by direction-agnostic key
///   as well. That index's own merge exposure is a separate question.
pub const PAIR_UNIQUE_RELATIONSHIPS: &[&str] = &["alternative_of", "shifted_to"];

/// Migration 358's anti-symmetric pair index on in-force claim/claim
/// `shifted_to` edges. A unique violation of THIS index is a designed
/// refusal, not a fault, as one of [`ALTERNATIVE_OF_PAIR_INDEX`] is:
/// `From<sqlx::Error> for DbError` answers both as [`DbError::Refused`] of
/// kind `State` with [`PAIR_LINK_REFUSAL`], and a writer here that can read
/// the link in the way says which rule it met
/// ([`SHIFTED_TO_PAIR_REFUSAL`], [`ALTERNATIVE_OF_PAIR_REFUSAL`]).
///
/// [`DbError::Refused`]: crate::DbError::Refused
pub const SHIFTED_TO_PAIR_INDEX: &str = "edges_shifted_to_pair_uniq";

/// Migration 042's symmetric pair index on in-force `alternative_of` edges
/// (narrowed by 091). It has no endpoint-type conjunct.
pub const ALTERNATIVE_OF_PAIR_INDEX: &str = "edges_alternative_of_symmetric_uniq";

/// The caller-facing text of a pair index refusal where the writer did not
/// find the link in the way among the rows its session reads: one text for
/// every [`PAIR_UNIQUE_RELATIONSHIPS`] entry, which says nothing about what
/// is stored.
pub const PAIR_LINK_REFUSAL: &str =
    "this link could not be recorded between these two; leave it out";

/// The caller-facing text of an [`ALTERNATIVE_OF_PAIR_INDEX`] refusal where
/// the caller can read the link in the way. It names no id.
pub const ALTERNATIVE_OF_PAIR_REFUSAL: &str =
    "relationship `alternative_of` refused: these two already carry an in-force `alternative_of` \
     edge, in one direction or the other, and a pair carries at most one";

/// The caller-facing text of a [`SHIFTED_TO_PAIR_INDEX`] refusal where the
/// caller can read the link in the way. It names no edge or claim id and does
/// not say which direction holds.
pub const SHIFTED_TO_PAIR_REFUSAL: &str =
    "relationship `shifted_to` refused: these two claims already carry an in-force `shifted_to` \
     edge, in one direction or the other, and a pair of claims carries at most one (a duplicate \
     says nothing new, and the reversal would say each value succeeded the other)";

/// SQL predicate selecting edges that are currently in force.
///
/// `edges` is bitemporal via `valid_from` / `valid_to` (migration 001), but until
/// this predicate existed the column was decorative: exactly ONE query in the
/// workspace filtered on it (`EdgeRepository::get_current_edges`, since removed:
/// it had no caller, and it was also the last byte-exact relationship filter
/// that took a `relationship` parameter, backlog 5ff9c9d9), and 6 of 987,857 production rows carried a value. Every belief-bearing read saw retracted edges as live.
///
/// That absence is why `MatchCandidateRepo::retire` used to hard-DELETE edges
/// rather than retract them — a soft retraction that nothing honours retracts
/// nothing. With the predicate enforced on the derivation path, retirement is
/// non-destructive: `retire` now retracts the edge (closes `valid_to`) and
/// deletes only the derived `bp_messages`, `factors` and edge-slot
/// `mass_functions`.
///
/// `valid_to IS NULL` means "ongoing or atemporal" and is the overwhelmingly
/// common case, so the predicate is written NULL-first to short-circuit.
pub const EDGE_IN_FORCE: &str = "(e.valid_to IS NULL OR e.valid_to > now())";

/// The entity types whose rows carry a visibility and an owner group, with the
/// table that holds them: `epigraph_node_tenancy`'s, and `trace`. An `agent`
/// carries a scope instead ([`end_readable`]).
const TENANTED_ENDS: [(&str, &str); 12] = [
    ("claim", "claims"),
    ("paper", "papers"),
    ("evidence", "evidence"),
    ("trace", "reasoning_traces"),
    ("workflow", "workflows"),
    ("frame", "frames"),
    ("context", "contexts"),
    ("perspective", "perspectives"),
    ("community", "communities"),
    ("experiment", "experiments"),
    ("experiment_result", "experiment_results"),
    ("analysis", "analyses"),
];

/// The other entity types whose ends have a rule ([`readable_rows`]).
const OTHER_CHECKED_ENDS: [&str; 2] = ["agent", "event"];

/// SQL: the viewer can read the entity `id` of type `ty` (both SQL
/// expressions) at one end of an edge. It carries `{VISIBILITY:er}` markers, so
/// pass the statement through [`crate::visibility::Viewer::splice`].
///
/// An `event` has no tenancy columns; its row policy alone decides (migration
/// 538). An end of any other type is readable. One whose row is gone is not: on
/// a stamped connection a row the policies hide and a missing row are the same
/// thing.
///
/// Each arm is a scalar subquery, not an `EXISTS`: the planner may answer an
/// `EXISTS` by hashing the whole table, which a read that stops at its `LIMIT`
/// must not pay for. This one is always a primary-key probe, and `CASE` runs
/// only the arm of the end's type.
fn end_readable(id: &str, ty: &str) -> String {
    let mut sql = format!("(CASE {ty}");
    let tenanted = TENANTED_ENDS.iter().map(|(name, _)| *name);
    for name in tenanted.chain(OTHER_CHECKED_ENDS) {
        let Some(rows) = readable_rows(name) else {
            continue;
        };
        sql.push_str(&format!(
            " WHEN '{name}' THEN (SELECT true FROM {rows} \
               WHERE er.id = {id} /* {{VISIBILITY:er}} */)"
        ));
    }
    sql.push_str(" ELSE true END) IS TRUE");
    sql
}

/// SQL: the rows `er` of entity type `ty` with the tenancy that decides who
/// reads them, for a `FROM` whose `WHERE` carries `{VISIBILITY:er}`. `None` for
/// a type whose every end is readable. The one statement of the rule:
/// [`end_readable`] asks it for one id, [`with_readable_ends`] for a page of
/// them.
fn readable_rows(ty: &str) -> Option<String> {
    if let Some((_, table)) = TENANTED_ENDS.iter().find(|(name, _)| *name == ty) {
        return Some(format!("{table} er"));
    }
    match ty {
        "agent" => Some(
            "(SELECT a.id, a.scope_group_id AS owner_group_id, \
                     CASE WHEN a.scope_group_id IS NULL THEN 'public' ELSE 'group' END \
                         AS visibility \
                FROM agents a) er"
                .to_string(),
        ),
        "event" => Some(
            "(SELECT v.id, 'public' AS visibility, NULL::uuid AS owner_group_id \
                FROM events v) er"
                .to_string(),
        ),
        _ => None,
    }
}

/// The rows among `rows` whose two ends `viewer` can both read, in their order:
/// [`ends_readable`] for edges already in hand. It asks one statement per entity
/// type among the ends, over the distinct ids, so the end a page of a node's
/// edges has in common is looked up once.
async fn with_readable_ends(
    conn: &mut sqlx::PgConnection,
    viewer: &crate::visibility::Viewer,
    rows: Vec<EdgeRow>,
) -> Result<Vec<EdgeRow>, DbError> {
    let Some(groups) = viewer.group_bind() else {
        return Ok(rows);
    };
    let mut ends: BTreeMap<&str, HashSet<Uuid>> = BTreeMap::new();
    for row in &rows {
        for (ty, id) in [
            (&row.source_type, row.source_id),
            (&row.target_type, row.target_id),
        ] {
            ends.entry(ty).or_default().insert(id);
        }
    }
    // A type that is not a key here has no rule: its ends are readable.
    let mut readable: HashMap<String, HashSet<Uuid>> = HashMap::new();
    for (ty, ids) in ends {
        let Some(from) = readable_rows(ty) else {
            continue;
        };
        let ids: Vec<Uuid> = ids.into_iter().collect();
        let sql = viewer.splice(
            &format!(
                "SELECT er.id FROM {from} \
                 WHERE er.id = ANY($1::uuid[]) /* {{VISIBILITY:er}} */"
            ),
            2,
        );
        let found = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(&ids)
            .bind(groups)
            .fetch_all(&mut *conn)
            .await?;
        readable.insert(ty.to_string(), found.into_iter().collect());
    }
    let reads = |ty: &str, id: &Uuid| readable.get(ty).is_none_or(|ids| ids.contains(id));
    Ok(rows
        .into_iter()
        .filter(|r| reads(&r.source_type, &r.source_id) && reads(&r.target_type, &r.target_id))
        .collect())
}

/// The columns of an [`EdgeRow`], of `edges e`.
const EDGE_ROW: &str = "e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                        e.relationship, e.properties, e.valid_from, e.valid_to";

/// The first `limit` edges in `order` that match `filter` and that `viewer` can
/// read with both of their ends.
///
/// `filter` and `order` are SQL over `edges e`; `order` must be total. `filter`
/// binds `$1..`, and `args` gives those values, afresh for each statement.
///
/// The ends are checked on the rows the page reaches, not on every match. The
/// first read takes a little more than `limit` rows, so that the database keeps
/// only those while it sorts, and leaves out the ones with an unreadable end.
/// Only when that leaves the page short, and there were more matches, a second
/// statement walks them all in order until the page is full. So a page is short
/// only when nothing more can be shown.
async fn readable_page(
    conn: &mut sqlx::PgConnection,
    viewer: &crate::visibility::Viewer,
    filter: &str,
    order: &str,
    args: impl Fn() -> Result<PgArguments, sqlx::error::BoxDynError>,
    limit: i64,
) -> Result<Vec<EdgeRow>, DbError> {
    let args = |limit: i64| {
        let mut args = args().map_err(sqlx::Error::Encode)?;
        args.add(limit).map_err(sqlx::Error::Encode)?;
        let next = args.len() + 1;
        if let Some(g) = viewer.group_bind() {
            args.add(g).map_err(sqlx::Error::Encode)?;
        }
        Ok::<_, sqlx::Error>((args, next))
    };
    let ends = ends_readable(viewer);
    let first = if ends.is_empty() {
        limit
    } else {
        limit.saturating_add(limit / 4).saturating_add(50)
    };
    let (bound, groups_at) = args(first)?;
    let limit_at = groups_at - 1;
    let sql = viewer.splice(
        &format!(
            "SELECT {EDGE_ROW} FROM edges e \
             WHERE {filter} /* {{EDGE_VISIBILITY:e}} */ \
             ORDER BY {order} LIMIT ${limit_at}"
        ),
        groups_at,
    );
    let rows = sqlx::query_as_with::<_, EdgeRow, _>(&sql, bound)
        .fetch_all(&mut *conn)
        .await?;
    let wanted = usize::try_from(limit).unwrap_or(0);
    let more = i64::try_from(rows.len()).is_ok_and(|n| n == first);
    let mut page = with_readable_ends(&mut *conn, viewer, rows).await?;
    if page.len() >= wanted || !more {
        page.truncate(wanted);
        return Ok(page);
    }
    // `OFFSET 0` keeps the sort inside, so the end checks run on the rows in
    // order. It sorts only what the checks and the order read; the rest of the
    // row is read for the page.
    let (bound, _) = args(limit)?;
    let sql = viewer.splice(
        &format!(
            "SELECT {EDGE_ROW} FROM ( \
                 SELECT e.id FROM ( \
                     SELECT e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                            e.valid_from, e.created_at \
                     FROM edges e WHERE {filter} /* {{EDGE_VISIBILITY:e}} */ \
                     ORDER BY {order} OFFSET 0 \
                 ) e WHERE true{ends} ORDER BY {order} LIMIT ${limit_at} \
             ) page JOIN edges e ON e.id = page.id ORDER BY {order}"
        ),
        groups_at,
    );
    Ok(sqlx::query_as_with::<_, EdgeRow, _>(&sql, bound)
        .fetch_all(&mut *conn)
        .await?)
}

/// SQL, for `edges e`: `viewer` can read both of the edge's ends, in the form
/// ` AND ...` to append to a `WHERE`. Together with `{EDGE_VISIBILITY:e}` it is
/// the rule for showing an edge: the edge's own tenancy alone does not decide.
/// Empty for an unrestricted or elevated viewer, whose markers filter nothing.
fn ends_readable(viewer: &crate::visibility::Viewer) -> String {
    if viewer.group_bind().is_none() {
        return String::new();
    }
    format!(
        " AND {} AND {}",
        end_readable("e.source_id", "e.source_type"),
        end_readable("e.target_id", "e.target_type")
    )
}

/// [`ends_readable`] for the edges of a node the statement already checks by
/// itself: only the end that is not `node` (a SQL expression) is probed.
pub(crate) fn other_end_readable(viewer: &crate::visibility::Viewer, node: &str) -> String {
    if viewer.group_bind().is_none() {
        return String::new();
    }
    format!(
        " AND (e.source_id = {node} OR {}) AND (e.target_id = {node} OR {})",
        end_readable("e.source_id", "e.source_type"),
        end_readable("e.target_id", "e.target_type")
    )
}

/// [`EDGE_IN_FORCE`] for queries that select from `edges` without an alias.
///
/// Kept as a separate constant rather than a format arg so both spellings are
/// greppable and a reviewer can see every enforcement site by searching for
/// `EDGE_IN_FORCE`.
pub const EDGE_IN_FORCE_UNALIASED: &str = "(valid_to IS NULL OR valid_to > now())";

/// One live BBA an in-force `claim -> claim` edge gives, as
/// [`EdgeRepository::live_edge_bbas_sourced_by`] reads it.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct SourcedEdgeBba {
    /// The row.
    pub mass_function_id: Uuid,
    /// The claim holding it: the edge's target, except for a row left behind
    /// on a claim the edge no longer points at.
    pub holder_id: Uuid,
    /// The edge it is keyed on.
    pub edge_id: Uuid,
    /// The edge's source, whose interval the row was derived from.
    pub source_id: Uuid,
    /// The edge's target now.
    pub target_id: Uuid,
    /// The edge's relationship, as stored.
    pub relationship: String,
    /// Whether the source is a current claim.
    pub source_current: bool,
}

/// One edge's endpoints and stored tenancy, as
/// [`EdgeRepository::tenancy_incident_to`] reads it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IncidentEdgeTenancy {
    /// The edge.
    pub id: Uuid,
    /// Its source.
    pub source_id: Uuid,
    /// Its source's type.
    pub source_type: String,
    /// Its target.
    pub target_id: Uuid,
    /// Its target's type.
    pub target_type: String,
    /// Its relationship, as stored.
    pub relationship: String,
    /// `visibility`.
    pub visibility: Option<String>,
    /// `owner_group_id`.
    pub owner_group_id: Option<Uuid>,
    /// `co_owner_group_id`.
    pub co_owner_group_id: Option<Uuid>,
}

/// One claim that depends on a claim about to be retired, as
/// [`EdgeRepository::claim_dependents`] reads it: the dependent claim, the
/// in-force edge that makes it one, and the dependent's cached belief.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow, serde::Serialize)]
pub struct ClaimDependentRow {
    /// The dependent claim.
    pub claim_id: Uuid,
    /// The edge that links it to the retired claim.
    pub edge_id: Uuid,
    /// That edge's relationship, lower-cased (`supports` or `corroborates`).
    pub relationship: String,
    /// The dependent's role (`claim_role::CLAIM_ROLE_SQL`): `atom`,
    /// `compound`, `standalone`, `procedural` or `rule`. A compound's cached
    /// belief below is a fold of its OWN BBAs, not a value derived from its
    /// leaves, so a reader of it needs the role.
    pub role: String,
    /// The dependent's `truth_value`.
    pub truth_value: f64,
    /// The dependent's cached DS belief, `None` when it has none.
    pub belief: Option<f64>,
    /// The dependent's cached DS plausibility, `None` when it has none.
    pub plausibility: Option<f64>,
    /// The dependent's cached pignistic probability, `None` when it has none.
    pub pignistic_prob: Option<f64>,
}

/// One agent's write-path classifications over a window, counted from the
/// `AUTHORED` and `CORROBORATED` edges its `submit_claim` / `memorize`
/// submissions wrote ([`EdgeRepository::authored_write_telemetry`], backlog
/// c9e81bb0). Every count is over the edges (and claims) the viewer can read.
#[derive(Debug, Clone, Default, PartialEq, Eq, sqlx::FromRow)]
pub struct AuthoredWriteTelemetry {
    /// Submissions: one edge each (`AUTHORED` for an insertion,
    /// `CORROBORATED` for a corroboration or a content-hash dedup).
    pub submissions: i64,
    /// Submissions that inserted a claim (`was_created`).
    pub insertions: i64,
    /// Submissions that corroborated an existing claim instead of inserting.
    pub corroborated: i64,
    /// Submissions that found the agent's own claim by exact content and
    /// inserted nothing (neither inserted nor corroborated).
    pub content_hash_dedups: i64,
    /// Submissions whose edge carries a `novelty_band`; the rest were written
    /// before the band was recorded.
    pub with_band: i64,
    /// `novelty_band = 'fresh'`.
    pub fresh: i64,
    /// `novelty_band = 'near_duplicate'`.
    pub near_duplicate: i64,
    /// `novelty_band = 'duplicate_inserted'`.
    pub duplicate_inserted: i64,
    /// `novelty_band = 'exact_resubmit'`.
    pub exact_resubmit: i64,
    /// `novelty_band = 'skipped'`.
    pub skipped: i64,
    /// Insertions the gate ran on (band `fresh`, `near_duplicate` or
    /// `duplicate_inserted`): the denominator of the distance-based rates.
    pub gated_insertions: i64,
    /// Gated insertions whose nearest readable claim was within the
    /// false-create band `[min, max)`.
    pub false_creates: i64,
    /// Insertions whose claim carries the `near-duplicate` label (a caller may
    /// set it too; counts edges written before the band was recorded).
    pub near_duplicate_labelled: i64,
}

/// A row from the edges table
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EdgeRow {
    pub id: Uuid,
    pub source_id: Uuid,
    pub source_type: String,
    pub target_id: Uuid,
    pub target_type: String,
    pub relationship: String,
    pub properties: serde_json::Value,
    pub valid_from: Option<chrono::DateTime<chrono::Utc>>,
    pub valid_to: Option<chrono::DateTime<chrono::Utc>>,
}

impl EdgeRow {
    /// Whether the edge is out of force at `now`: its window is closed and
    /// the close is not in the future. The negation of [`EDGE_IN_FORCE`]
    /// evaluated in Rust, so a reader that already holds the row reports the
    /// same answer an in-force read would. Pass the database clock
    /// ([`EdgeRepository::db_now`]), as `EDGE_IN_FORCE` reads `now()`; a
    /// `valid_to` in the future is scheduled, not retired.
    #[must_use]
    pub fn retired_at(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        self.valid_to.is_some_and(|t| t <= now)
    }
}

/// Which end of an edge a node sits on, for [`IncidentEdges`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeEnd {
    /// The node is the edge's source: its outgoing edges.
    Source,
    /// The node is the edge's target: its incoming edges.
    Target,
}

/// The edges on one end of one node, for the bounded reads
/// [`EdgeRepository::incident_page`] and
/// [`EdgeRepository::count_retired_incident`].
#[derive(Debug, Clone, Copy)]
pub struct IncidentEdges<'a> {
    pub node_id: Uuid,
    /// The node's entity type as the edge records it (`"claim"`, `"paper"`).
    pub node_type: &'a str,
    pub end: EdgeEnd,
    /// Keep one relationship only, in every stored spelling of it
    /// (`relationship_spellings`). `None` keeps all.
    pub relationship: Option<&'a str>,
}

impl IncidentEdges<'_> {
    /// The `WHERE` conjuncts over `$1..$3`, for `edges e`.
    const fn filter_sql(&self) -> &'static str {
        match self.end {
            EdgeEnd::Source => {
                "e.source_id = $1 AND e.source_type = $2 \
                 AND ($3::text[] IS NULL OR e.relationship = ANY($3::text[]))"
            }
            EdgeEnd::Target => {
                "e.target_id = $1 AND e.target_type = $2 \
                 AND ($3::text[] IS NULL OR e.relationship = ANY($3::text[]))"
            }
        }
    }

    /// [`ends_readable`] for these edges. The node's own end is `$1` / `$2`, so
    /// it is probed once for the whole read and not once per edge.
    fn ends_readable(&self, viewer: &crate::visibility::Viewer) -> String {
        if viewer.group_bind().is_none() {
            return String::new();
        }
        let other = match self.end {
            EdgeEnd::Source => end_readable("e.target_id", "e.target_type"),
            EdgeEnd::Target => end_readable("e.source_id", "e.source_type"),
        };
        format!(" AND {} AND {other}", end_readable("$1", "$2"))
    }
}

/// Why a session that can READ an edge was refused a patch, retract or delete
/// of it (migrations 115/117/120: edge writes are owner / co-owner scoped).
///
/// A refusal is named, never reported as "not found": the caller can see the
/// edge, so "not found" would misreport a denial as absence. An edge the caller
/// cannot see keeps the not-found answer, so this is no existence oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeRefusal {
    /// The edge is owned by a group this session cannot write (another
    /// writer's edge, or a group-private edge the session only reads).
    OwnedByAnotherWriter,
    /// The edge is world-owned: a legacy edge with no attributable author, an
    /// edge written without a principal, or a structural edge outside operator
    /// decision D8's scope. Only the administrative (maintenance) path changes
    /// it.
    Administrative,
}

impl EdgeRefusal {
    /// The machine-readable rule, as the refusal bodies carry it.
    #[must_use]
    pub const fn rule(self) -> &'static str {
        match self {
            Self::OwnedByAnotherWriter => "owned_by_another_writer",
            Self::Administrative => "administrative_edge",
        }
    }

    /// The caller-facing text, naming the rule. `action` is what was refused
    /// ("patch", "retract", "delete").
    #[must_use]
    pub fn message(self, id: Uuid, action: &str) -> String {
        match self {
            Self::OwnedByAnotherWriter => format!(
                "edge {id} is owned by another writer: only its owner (or co-owner) may {action} \
                 it; nothing was written"
            ),
            Self::Administrative => format!(
                "edge {id} is an administrative (world-owned) edge; admin-only: no application \
                 session may {action} it; nothing was written"
            ),
        }
    }
}

/// The reason an `edge_retract` deferral records (the server's own text; it
/// names no row and reaches the edge's owner).
pub const EDGE_RETRACT_DEFERRAL_REASON: &str =
    "the edge's owner withdrew it; any other writer's BBAs keyed on it are removed, and the \
     affected beliefs re-derived, by the maintenance replay (operator decision D1)";

/// Whether `relationship`, in any spelling, is the symmetric `alternative_of`.
fn is_alternative_of(relationship: &str) -> bool {
    canonical_relationship(relationship) == "alternative_of"
}

/// How an application act left an edge, for [`EdgeRepository::withdraw_edge_bbas_conn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeWithdrawal {
    /// The act set `valid_to` (a retract, or a patch that closed the window).
    /// Only a `valid_to <= now()` counts: a FUTURE-dated retraction withdraws
    /// nothing yet and records nothing (its cleanup once it passes is a
    /// follow-up).
    Retracted,
    /// The act is about to DELETE the row (the workflow step rewire). Call the
    /// cleanup BEFORE the DELETE: the deferral's act check reads the row. The
    /// cleanup closes the row's window (`valid_to = now()`) first, since the
    /// definer admits only an edge out of force.
    BeingDeleted,
}

/// What [`EdgeRepository::withdraw_edge_bbas_conn`] did in the caller's act.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct BbaCleanup {
    /// The caller's OWN edge-keyed BBAs deleted in its act.
    pub deleted: u64,
    /// The `cascade.deferred` row (cause `edge_retract`) that hands every
    /// other writer's BBAs keyed on the edge to the administrative replay;
    /// `None` when no BBA is keyed on the edge's slot or the retraction is
    /// future-dated.
    pub deferral_event_id: Option<Uuid>,
}

/// What [`EdgeRepository::remove_withdrawn_edge_bbas_conn`] did on the
/// maintenance connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WithdrawnEdgeBbas {
    /// Whether the edge was absent or out of force at the time of the call
    /// (the state the removal requires). `false`: nothing was removed.
    pub withdrawn: bool,
    /// Edge-keyed BBAs removed.
    pub deleted: u64,
    /// The distinct claims those BBAs lived on (their belief is re-derived).
    pub claims: Vec<Uuid>,
}

/// Which existing rows the create-or-get dedup probe counts as "present".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DedupProbe {
    /// Only an in-force row ([`EDGE_IN_FORCE`]): a retracted link re-asserted
    /// is a new edge.
    InForce,
    /// Any row, retracted included: an idempotent re-run never resurrects a
    /// retracted edge.
    AnyState,
    /// The document ingest's marked write for ONE principal (the uuid): a row
    /// counts as present when it is marked by that principal (any state), or
    /// is unmarked, or is retracted. An in-force row marked by ANOTHER
    /// principal does not: each principal's ingest keeps its own row of the
    /// fact (see `crate::repos::ingest_written`).
    IngestPrincipal(Uuid),
}

/// Outcome of [`EdgeRepository::create_symmetric_if_absent_oriented`].
///
/// `source_id` / `target_id` are the endpoints AS RECORDED on the surviving
/// row, not necessarily the `(a, b)` the caller passed — on a dedup hit
/// against the reverse direction they are swapped. See that method's doc
/// comment for why belief-wiring callers must use these and not their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymmetricEdgeUpsert {
    pub edge_id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    /// `true` when this call inserted the row, `false` on a dedup hit.
    pub was_created: bool,
}

/// The columns the symmetric row-returning INSERT and its dedup probe read.
type SymmetricRow = (
    Uuid,
    Uuid,
    String,
    Uuid,
    String,
    String,
    serde_json::Value,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<chrono::DateTime<chrono::Utc>>,
);

fn symmetric_edge_row(r: SymmetricRow) -> EdgeRow {
    EdgeRow {
        id: r.0,
        source_id: r.1,
        source_type: r.2,
        target_id: r.3,
        target_type: r.4,
        relationship: r.5,
        properties: r.6,
        valid_from: r.7,
        valid_to: r.8,
    }
}

/// Repository for Edge operations
pub struct EdgeRepository;

/// One page of a `(created_at, id)` walk over a set of claims, for
/// [`EdgeRepository::links_onto_page`].
#[derive(Debug, Clone, Copy)]
pub struct PageLinkScope<'a> {
    /// The page's claims.
    pub page: &'a [Uuid],
    /// Every claim the walk is over; a claim outside it is never an end.
    pub among: &'a [Uuid],
    /// The page's last row.
    pub last: crate::repos::claim::LabelCursor,
    /// The walk's direction.
    pub order: crate::ClaimSortOrder,
    /// Where the walk began, when it began at an instant: the lower bound of
    /// an ascending walk, the upper bound of a descending one.
    pub start: Option<chrono::DateTime<chrono::Utc>>,
    /// The walk's current / superseded filter.
    pub is_current: Option<bool>,
}

/// One claim-to-claim link of [`EdgeRepository::links_among_claims`] or
/// [`EdgeRepository::links_onto_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimLinkRow {
    /// The edge's id.
    pub id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    /// Lower-cased relationship name.
    pub relationship: String,
}

/// Before an `executes` edge onto a claim is inserted, take that claim's step
/// lineage lock in SHARE mode (`WorkflowRepository::lock_step_lineage_shared`,
/// backlog bf2e9aa6), held to the end of the writer's transaction, so the
/// edge serializes against an `evolve_step` of the lineage, whose authority
/// gate must see it; a target this session cannot read is refused as not
/// found. Any other edge takes no lock. On a connection only: a
/// transaction-scoped lock taken on a pool executor would end with its own
/// statement, so [`EdgeRepository::create`] on a pool takes none (no
/// `executes` writer uses that form; every one writes on its transaction).
async fn lock_executes_target(
    conn: &mut sqlx::PgConnection,
    relationship: &str,
    target_type: &str,
    target_id: Uuid,
) -> Result<(), DbError> {
    if target_type == "claim" && canonical_relationship(relationship) == "executes" {
        crate::repos::workflow::WorkflowRepository::lock_step_lineage_shared(conn, target_id)
            .await?;
    }
    Ok(())
}

/// Key class of the per-claim link lock: the first key of
/// `pg_advisory_xact_lock(hashtext(LINK_ENDPOINT_LOCK), hashtext(<claim id>))`.
const LINK_ENDPOINT_LOCK: &str = "epigraph.link_endpoint";

/// Before a create-or-get claim link probes for an edge in force, take both
/// endpoints' link locks in SHARE mode (backlog 54ae8f50), held to the end of
/// the writer's transaction. A supersession cascade holds the same lock
/// EXCLUSIVELY on the claim it moves edges onto
/// ([`EdgeRepository::lock_link_endpoint_for_repoint`]), so of a link and a
/// cascade that state one fact, the second waits and then sees the first's
/// edge: the cascade leaves its twin on the retired claim, the link returns the
/// moved edge. Link writers do not wait for each other.
///
/// Claim-to-claim links only: they are what a cascade moves and what the link
/// tools repeat. The document ingest's walk takes them on the claims waiting for
/// review among its links' ends only (`CandidateStateRepository`'s commit is the
/// other side), so a large document does not fill the lock table.
///
/// In a transaction only; the probe that follows must be a statement of its
/// own, whose snapshot is taken after the wait.
///
/// The order a caller keeps: LINK FIRST, then write the endpoints' claim rows
/// (belief, labels, retirement). A cascade onto a chain's head holds the
/// exclusive lock while it waits for the chain's rows, so a transaction that
/// updated an existing head's row and then links that head deadlocks with it.
/// A claim the transaction itself inserted is exempt: no cascade can name it.
///
/// The commit of a candidate claim holds the same lock EXCLUSIVELY too
/// (`CandidateStateRepository::lock_claims_for_commit`), so of a link and the
/// commit of one of its ends the second sees the first, and wires the link.
///
/// A create-or-get of a link that is not there takes the link's own lock next
/// ([`lock_link_fact`]), and only then writes.
pub(crate) async fn lock_link_endpoints(
    conn: &mut sqlx::PgConnection,
    source: (Uuid, &str),
    target: (Uuid, &str),
) -> Result<(), DbError> {
    if source.1 != "claim" || target.1 != "claim" {
        return Ok(());
    }
    EdgeRepository::lock_link_endpoints_shared(conn, &[source.0, target.0]).await
}

/// Key class of the per-link lock ([`lock_link_fact`]).
const LINK_FACT_LOCK: &str = "epigraph.link_fact";

/// Before a create-or-get inserts a claim-to-claim link it did not find in
/// force, take the link's own lock, EXCLUSIVE, to the end of the writer's
/// transaction, and look again: of two writers of one link the second then
/// finds the first's edge. The end locks are shared, so they do not order the
/// two, and no unique index does for most links: the symmetric ones' index
/// covers the matcher's rows only. A link that is found takes no lock.
///
/// One key for every spelling of a case-folded relationship, and one for both
/// directions of a relationship that states one fact either way round
/// ([`link_fact_key`]).
///
/// # The order of the link locks
///
/// Every writer of claim-to-claim links takes them in this order, each to the
/// end of its transaction:
///
/// 1. the ends' locks ([`lock_link_endpoints`]), in id order;
/// 2. the links' own locks (this one), in key order. Belief wiring that has to
///    order the writers of one symmetric link takes this same lock;
/// 3. claim rows, in id order.
///
/// So a writer of several links takes the locks of 1 and 2 for all of them
/// before its first link ([`EdgeRepository::lock_link_endpoints_shared`],
/// [`EdgeRepository::lock_link_facts`]). The document ingest's walk takes those
/// of 1 for the ends waiting for review only, and those of 2 for the links it
/// is about to add between claims that were stored before it
/// ([`EdgeRepository::lock_missing_link_facts`]); it writes its links and
/// commits before it wires any.
async fn lock_link_fact(conn: &mut sqlx::PgConnection, key: &str) -> Result<(), DbError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))")
        .bind(LINK_FACT_LOCK)
        .bind(key)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The key [`lock_link_fact`] takes for the claim-to-claim link
/// `source -relationship-> target`: the smaller id first where the reverse link
/// states the same fact.
fn link_fact_key(source: Uuid, target: Uuid, relationship: &str) -> String {
    let relationship = canonical_relationship(relationship);
    let (source, target) =
        if is_symmetric_claim_relationship(relationship) || is_alternative_of(relationship) {
            (source.min(target), source.max(target))
        } else {
            (source, target)
        };
    format!("{source} {relationship} {target}")
}

/// The locks of a create-or-get of the symmetric claim link `a -relationship- b`:
/// both ends' ([`lock_link_endpoints`]) and, when no such link is in force in
/// either direction, the link's own ([`lock_link_fact`]). The create's own
/// probe, a later statement, then sees what the wait was for.
async fn lock_symmetric_link(
    conn: &mut sqlx::PgConnection,
    a: Uuid,
    b: Uuid,
    relationship: &str,
) -> Result<(), DbError> {
    lock_link_endpoints(conn, (a, "claim"), (b, "claim")).await?;
    let counts = write_sees_sql("edges");
    let stored: bool = sqlx::query_scalar(&format!(
        "-- VISIBILITY-EXEMPT: symmetric-dedup probe inside a WRITE path; it only
         -- decides whether the write takes a lock.
         SELECT EXISTS (SELECT 1 FROM edges
          WHERE ((source_id = $1 AND target_id = $2)
              OR (source_id = $2 AND target_id = $1))
            AND source_type = 'claim' AND target_type = 'claim'
            AND relationship = ANY($3)
            AND {EDGE_IN_FORCE_UNALIASED} AND {counts})"
    ))
    .bind(a)
    .bind(b)
    .bind(relationship_spellings(relationship))
    .fetch_one(&mut *conn)
    .await?;
    if !stored {
        lock_link_fact(conn, &link_fact_key(a, b, relationship)).await?;
    }
    Ok(())
}

/// How often a mark or an un-mark takes its locks, at most, while the links it will move
/// go on naming more claims. After the last round it goes on with what it holds.
const MARK_LOCK_ROUNDS: usize = 5;

impl EdgeRepository {
    /// The per-link lock of a create-or-get (`lock_link_fact`) on each of
    /// `links` (claim source, claim target, relationship), in one order for
    /// every writer, to the end of the transaction. For a writer of several
    /// links that writes claim rows between them: after
    /// [`Self::lock_link_endpoints_shared`], before the first link.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub async fn lock_link_facts(
        conn: &mut sqlx::PgConnection,
        links: &[(Uuid, Uuid, &str)],
    ) -> Result<(), DbError> {
        let keys: std::collections::BTreeSet<String> = links
            .iter()
            .map(|&(source, target, relationship)| link_fact_key(source, target, relationship))
            .collect();
        for key in &keys {
            lock_link_fact(&mut *conn, key).await?;
        }
        Ok(())
    }

    /// [`Self::lock_link_facts`] for a document ingest, whose `links` have no
    /// upper limit: on those that no row states yet, a retracted one included
    /// (the probe of
    /// [`Self::create_if_absent_including_retracted_signed_conn`]). A link that
    /// is found takes no lock, so a document sent again takes none for the
    /// links it stored before. Past a small number the locks come out of the
    /// ingests' share of the lock table ("Bulk slots" on
    /// [`ClaimRepository::lock_content_hash_agent`]).
    ///
    /// # Errors
    /// [`crate::errors::bulk_claims_refusal`] when too little of that share is
    /// free, or the lock table is full: the caller rolls back and may send the
    /// document again. [`DbError::QueryFailed`] on other database errors.
    pub async fn lock_missing_link_facts(
        conn: &mut sqlx::PgConnection,
        links: &[(Uuid, Uuid, &str)],
    ) -> Result<(), DbError> {
        // One row per link and stored spelling, both ways round where the
        // create finds the link either way round.
        let (mut of, mut sources, mut targets, mut spellings) = (vec![], vec![], vec![], vec![]);
        for (i, &(source, target, relationship)) in (0_i64..).zip(links) {
            let mut ends = vec![(source, target)];
            if is_alternative_of(relationship) {
                ends.push((target, source));
            }
            for (source, target) in ends {
                for spelling in relationship_spellings(relationship) {
                    of.push(i);
                    sources.push(source);
                    targets.push(target);
                    spellings.push(spelling);
                }
            }
        }
        let counts = write_sees_sql("e");
        let stored: std::collections::HashSet<i64> = sqlx::query_scalar(&format!(
            "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path (retracted rows\n\
             -- included); it only decides which links the write locks.\n\
             SELECT l.i FROM unnest($1::int8[], $2::uuid[], $3::uuid[], $4::text[]) \
                          AS l(i, source_id, target_id, relationship) \
              WHERE EXISTS (SELECT 1 FROM edges e \
                             WHERE e.source_id = l.source_id AND e.target_id = l.target_id \
                               AND e.relationship = l.relationship AND {counts})"
        ))
        .bind(&of)
        .bind(&sources)
        .bind(&targets)
        .bind(&spellings)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .collect();
        let missing: Vec<_> = (0_i64..)
            .zip(links)
            .filter(|(i, _)| !stored.contains(i))
            .map(|(_, link)| *link)
            .collect();
        ClaimRepository::draw_bulk_slots_for_links(&mut *conn, missing.len()).await?;
        Self::lock_link_facts(conn, &missing)
            .await
            .map_err(crate::errors::full_lock_table_refusal)
    }

    /// The shared half of the per-claim link lock (`lock_link_endpoints`) on
    /// each of `claims`, in id order, to the end of the transaction. For a
    /// writer of several links, before the first of them: its later links'
    /// locks are then already held, so it never waits for one while it holds a
    /// claim row.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub async fn lock_link_endpoints_shared(
        conn: &mut sqlx::PgConnection,
        claims: &[Uuid],
    ) -> Result<(), DbError> {
        // One order for every writer, a statement per claim: a single SELECT
        // over a set does not promise the order it locks in.
        for id in claims.iter().collect::<std::collections::BTreeSet<_>>() {
            sqlx::query(
                "SELECT pg_advisory_xact_lock_shared(hashtext($1), hashtext($2::uuid::text))",
            )
            .bind(LINK_ENDPOINT_LOCK)
            .bind(id)
            .execute(&mut *conn)
            .await?;
        }
        Ok(())
    }

    /// The exclusive half of the per-claim link lock (`lock_link_endpoints`): a
    /// supersession cascade takes it on the claim it is about to move edges
    /// onto, and holds it to the end of its transaction. Links that name the
    /// claim and are in flight commit first; later ones wait and then see the
    /// moved edges. One key per cascade. The commit of a candidate claim takes
    /// it too, on each claim it commits, before the claim's state changes.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub(crate) async fn lock_link_endpoint_for_repoint(
        conn: &mut sqlx::PgConnection,
        claim: Uuid,
    ) -> Result<(), DbError> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2::uuid::text))")
            .bind(LINK_ENDPOINT_LOCK)
            .bind(claim)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// The per-claim link lock of `claim`, exclusive
    /// ([`Self::lock_link_endpoint_for_repoint`]) or shared
    /// ([`Self::lock_link_endpoints_shared`]), if no other session is in its way:
    /// `false`, and nothing taken, if one is. For a writer that holds claim rows.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub(crate) async fn try_lock_link_endpoint(
        conn: &mut sqlx::PgConnection,
        claim: Uuid,
        exclusive: bool,
    ) -> Result<bool, DbError> {
        let sql = if exclusive {
            "SELECT pg_try_advisory_xact_lock(hashtext($1), hashtext($2::uuid::text))"
        } else {
            "SELECT pg_try_advisory_xact_lock_shared(hashtext($1), hashtext($2::uuid::text))"
        };
        Ok(sqlx::query_scalar(sql)
            .bind(LINK_ENDPOINT_LOCK)
            .bind(claim)
            .fetch_one(&mut *conn)
            .await?)
    }

    /// The claims that `claims`' links in force name at either end (an evidence
    /// end's claim with them), and `claims` themselves, locked `FOR KEY SHARE` in
    /// id order. For a writer that is about to re-point those links: the tenancy
    /// trigger locks the ends of each link after the link's own row (544), and an
    /// act that changes who reads one of the claims holds the claim before it
    /// writes its links. Taken here first, the two wait for each other instead of
    /// deadlocking. The workflows those links name come before the claims, as the
    /// trigger and every act take them; a writer that locks a claim before it calls
    /// this has called [`Self::lock_plans_of_links_conn`] before that.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub(crate) async fn lock_claims_of_links_conn(
        conn: &mut sqlx::PgConnection,
        claims: &[Uuid],
    ) -> Result<(), DbError> {
        Self::lock_plans_of_links_conn(&mut *conn, claims).await?;
        Self::lock_claims_of_links_between_conn(conn, claims, None, None).await
    }

    /// The workflows `claims`' links in force name at either end, locked `FOR KEY
    /// SHARE` in id order: a writer that will re-point such a link takes them
    /// before its first claim row.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub(crate) async fn lock_plans_of_links_conn(
        conn: &mut sqlx::PgConnection,
        claims: &[Uuid],
    ) -> Result<(), DbError> {
        sqlx::query(
            "SELECT 1 FROM workflows w \
              WHERE w.id = ANY(ARRAY( \
                    SELECT e.source_id FROM edges e \
                     WHERE e.target_id = ANY($1) AND e.target_type = 'claim' \
                       AND e.source_type = 'workflow' AND e.valid_to IS NULL \
                    UNION \
                    SELECT e.target_id FROM edges e \
                     WHERE e.source_id = ANY($1) AND e.source_type = 'claim' \
                       AND e.target_type = 'workflow' AND e.valid_to IS NULL)) \
              ORDER BY w.id FOR KEY SHARE",
        )
        .bind(claims)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// The links in force between `claims` and other claims, locked in id order. For a
    /// writer that is about to re-point or retract them, after the claims
    /// ([`Self::lock_claims_of_links_conn`]). It moves the links to a claim and those
    /// from it in two statements, and a link between two claims that are retired at once
    /// is in the first statement of one move and the second of the other: without one
    /// order, two such links deadlock the moves. Only another claim's retirement
    /// re-points the same link, so a link to anything else is left out.
    ///
    /// Two triggers also update links, but leave their ends as they are:
    /// `epigraph_propagate_tenancy`, when a claim's owner or visibility changes, and
    /// `workflows_edges_inherit_tenancy`, when a plan's does. They write the link's own
    /// owner and visibility. The order here is one between retirements, not with them.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub(crate) async fn lock_links_between_claims_conn(
        conn: &mut sqlx::PgConnection,
        claims: &[Uuid],
    ) -> Result<(), DbError> {
        sqlx::query(
            r#"-- VISIBILITY-EXEMPT: WRITE path (locks); it returns nothing about a row.
            SELECT 1 FROM edges l
             WHERE l.id = ANY(ARRAY(
                       SELECT e.id FROM edges e
                        WHERE e.source_id = ANY($1) AND e.source_type = 'claim'
                          AND e.target_type = 'claim' AND e.valid_to IS NULL
                       UNION
                       SELECT e.id FROM edges e
                        WHERE e.target_id = ANY($1) AND e.target_type = 'claim'
                          AND e.source_type = 'claim' AND e.valid_to IS NULL))
             ORDER BY l.id FOR UPDATE"#,
        )
        .bind(claims)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// The locks a writer that retires `retired` onto `onto` needs, before it
    /// writes anything: the workflows and the claims of
    /// [`Self::lock_claims_of_links_conn`], with `retired`'s own row `FOR UPDATE` at
    /// its place in the one id order. Two retirements of claims that are linked to
    /// each other then wait for each other instead of deadlocking. A consolidation
    /// retires several claims at once: each of them so.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub(crate) async fn lock_claims_of_retirement_conn(
        conn: &mut sqlx::PgConnection,
        retired: &[Uuid],
        onto: Uuid,
    ) -> Result<(), DbError> {
        let claims = [retired, &[onto]].concat();
        Self::lock_claims_of_links_around_conn(conn, &claims, retired, &[]).await
    }

    /// The locks an un-mark of `dup` needs before it writes anything, as
    /// [`Self::lock_claims_of_retirement_conn`] for the mark: `dup`'s row `FOR
    /// UPDATE` and each claim of `chain` (its canonical, then what replaced it) `FOR
    /// SHARE`, each at its place in the one id order. The links of `chain` name every
    /// other duplicate of the same canonical, so two un-marks of one canonical need
    /// each other's row. The move of a superseded claim's links takes the same, with
    /// that claim for `dup` and its replacements for `chain`.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub(crate) async fn lock_claims_of_unmark_conn(
        conn: &mut sqlx::PgConnection,
        dup: Uuid,
        chain: &[Uuid],
    ) -> Result<(), DbError> {
        let claims = [chain, &[dup]].concat();
        Self::lock_claims_of_links_around_conn(conn, &claims, &[dup], chain).await
    }

    /// The workflows of `claims`' links, then their claims and `claims` in id order:
    /// `whole` `FOR UPDATE`, `kept` `FOR SHARE`, every other one `FOR KEY SHARE`. A
    /// statement has one lock strength, so there is one for each named claim and one
    /// for the claims between two of them.
    ///
    /// While this waits, another mark can bring `claims` a link to a claim with a lower
    /// id. The act asks for the claims of the links again and would lock that one out of
    /// order, so when the links name more than before, the locks are given back (a
    /// savepoint) and taken anew.
    async fn lock_claims_of_links_around_conn(
        conn: &mut sqlx::PgConnection,
        claims: &[Uuid],
        whole: &[Uuid],
        kept: &[Uuid],
    ) -> Result<(), DbError> {
        use sqlx::Acquire;
        let mut known = Self::ends_of_links_conn(&mut *conn, claims).await?;
        for again in (0..MARK_LOCK_ROUNDS).rev() {
            let mut tx = conn.begin().await?;
            Self::lock_claims_of_links_around_once_conn(&mut tx, claims, whole, kept).await?;
            let now = Self::ends_of_links_conn(&mut tx, claims).await?;
            if again == 0 || now.is_subset(&known) {
                tx.commit().await?;
                break;
            }
            tx.rollback().await?;
            known = now;
        }
        Ok(())
    }

    /// The claims, evidence and workflows `claims`' links in force name at either end.
    async fn ends_of_links_conn(
        conn: &mut sqlx::PgConnection,
        claims: &[Uuid],
    ) -> Result<std::collections::HashSet<Uuid>, DbError> {
        let ends: Vec<Uuid> = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path (which rows to lock); no caller is told the ids.
            SELECT e.target_id FROM edges e
             WHERE e.source_id = ANY($1) AND e.source_type = 'claim' AND e.valid_to IS NULL
               AND e.target_type IN ('claim', 'evidence', 'workflow')
            UNION
            SELECT e.source_id FROM edges e
             WHERE e.target_id = ANY($1) AND e.target_type = 'claim' AND e.valid_to IS NULL
               AND e.source_type IN ('claim', 'evidence', 'workflow')"#,
        )
        .bind(claims)
        .fetch_all(&mut *conn)
        .await?;
        Ok(ends.into_iter().collect())
    }

    /// One round of [`Self::lock_claims_of_links_around_conn`].
    async fn lock_claims_of_links_around_once_conn(
        conn: &mut sqlx::PgConnection,
        claims: &[Uuid],
        whole: &[Uuid],
        kept: &[Uuid],
    ) -> Result<(), DbError> {
        Self::lock_plans_of_links_conn(&mut *conn, claims).await?;
        let named: std::collections::BTreeSet<Uuid> = whole.iter().chain(kept).copied().collect();
        let mut after = None;
        for id in named {
            Self::lock_claims_of_links_between_conn(&mut *conn, claims, after, Some(id)).await?;
            let sql = if whole.contains(&id) {
                "-- VISIBILITY-EXEMPT: WRITE path (a lock); it returns nothing about a row.\n\
                 SELECT 1 FROM claims c WHERE c.id = $1 FOR UPDATE"
            } else {
                "-- VISIBILITY-EXEMPT: WRITE path (a lock); it returns nothing about a row.\n\
                 SELECT 1 FROM claims c WHERE c.id = $1 FOR SHARE"
            };
            sqlx::query(sql).bind(id).execute(&mut *conn).await?;
            after = Some(id);
        }
        Self::lock_claims_of_links_between_conn(conn, claims, after, None).await
    }

    /// `claims` and the claims their links in force name at either end, `FOR KEY
    /// SHARE` in id order: those with an id above `after` and below `before`.
    async fn lock_claims_of_links_between_conn(
        conn: &mut sqlx::PgConnection,
        claims: &[Uuid],
        after: Option<Uuid>,
        before: Option<Uuid>,
    ) -> Result<(), DbError> {
        sqlx::query(
            r#"-- VISIBILITY-EXEMPT: WRITE path (locks); it returns nothing about a row.
            WITH far AS (
                SELECT e.target_id AS id, e.target_type::text AS kind FROM edges e
                 WHERE e.source_id = ANY($1) AND e.source_type = 'claim' AND e.valid_to IS NULL
                UNION
                SELECT e.source_id, e.source_type::text FROM edges e
                 WHERE e.target_id = ANY($1) AND e.target_type = 'claim' AND e.valid_to IS NULL
            )
            SELECT 1 FROM claims c
             WHERE c.id = ANY($1 || ARRAY(
                       SELECT f.id FROM far f WHERE f.kind = 'claim'
                       UNION
                       SELECT v.claim_id FROM far f JOIN evidence v ON v.id = f.id
                        WHERE f.kind = 'evidence'))
               AND ($2::uuid IS NULL OR c.id > $2) AND ($3::uuid IS NULL OR c.id < $3)
             ORDER BY c.id FOR KEY SHARE"#,
        )
        .bind(claims)
        .bind(after)
        .bind(before)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// The subset of `ids` that name an edge `viewer` cannot read: the edge
    /// twin of [`crate::ClaimRepository::hidden_claim_ids`], over migration
    /// 450's `epigraph_edge_tenancy_by_ids` and the viewer's own edge predicate
    /// (a co-owned edge is read by a member of BOTH groups).
    ///
    /// For callers holding event payloads in memory (the webhook fan-out);
    /// `EventRepository::list_query` applies the same rule in SQL. An id that
    /// names no edge is not reported. The definer classifies the rows, so the
    /// answer does not depend on how `executor`'s session is stamped.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors; a caller deciding a
    /// disclosure must treat that as hidden.
    pub async fn hidden_edge_ids<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        ids: &[Uuid],
    ) -> Result<std::collections::HashSet<Uuid>, DbError> {
        if ids.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        let sql = viewer.splice(
            "SELECT ed.id FROM public.epigraph_edge_tenancy_by_ids($1) ed \
              WHERE (true /* {EDGE_VISIBILITY:ed} */) IS NOT TRUE",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?.into_iter().collect())
    }

    /// The database clock: `now()` on `executor`, the clock [`EDGE_IN_FORCE`]
    /// and every retirement check in SQL compare `valid_to` against. Inside a
    /// transaction it is the transaction's start time, as `now()` is there.
    /// Reads no table.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn db_now<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<chrono::DateTime<chrono::Utc>, DbError> {
        Ok(sqlx::query_scalar("SELECT now()")
            .fetch_one(executor)
            .await?)
    }

    /// Create a new edge relationship
    ///
    /// # Arguments
    /// * `executor` - A pool, connection, or transaction handle
    /// * `source_id` - Source entity UUID
    /// * `source_type` - Source entity type (e.g., "claim", "agent")
    /// * `target_id` - Target entity UUID
    /// * `target_type` - Target entity type
    /// * `relationship` - Relationship label (e.g., "supports", "refutes")
    /// * `properties` - Optional JSONB properties for the edge
    ///
    /// # Why the executor is generic
    ///
    /// A verb-edge (`AUTHORED`, `DERIVED_FROM`, `HAS_TRACE`) is emitted about a
    /// row that the same submission just wrote. Once that row's INSERT lives in a
    /// transaction, an edge emitted on a DIFFERENT connection points at a row no
    /// other session can see yet — so the edge has to be able to join the
    /// transaction. `&PgPool` and `&mut PgConnection` both satisfy
    /// [`sqlx::PgExecutor`], so the existing pool-taking callers compile
    /// unchanged.
    ///
    /// **If you pass a transaction and want the edge to stay BEST-EFFORT, wrap it
    /// in a SAVEPOINT.** A failed statement aborts the whole PostgreSQL
    /// transaction, so a `let _ = EdgeRepository::create(&mut *tx, …)` that
    /// swallows the error does not preserve the old warn-and-continue behaviour —
    /// it defers the failure to `COMMIT`, where it surfaces as
    /// `current transaction is aborted` with the real cause gone. See
    /// `epigraph-mcp/src/claim_helper.rs::emit_verb_edge_best_effort`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip(executor, properties))]
    pub async fn create<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Uuid, DbError> {
        crate::relation_types::check(relationship, source_type, target_type)?;
        let properties = properties.unwrap_or(serde_json::json!({}));
        let relationship = canonical_relationship(relationship);

        let row = sqlx::query!(
            r#"
            INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties, valid_from, valid_to)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING id
            "#,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to
        )
        .fetch_one(executor)
        .await?;

        Ok(row.id)
    }

    /// [`Self::create_signed_conn`] on a connection of `pool`, for a writer
    /// that writes on the pool itself (as [`Self::create`] on a pool does).
    ///
    /// # Errors
    /// As [`Self::create_signed_conn`], and `DbError::QueryFailed` if no
    /// connection can be acquired.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_signed(
        pool: &PgPool,
        key: Option<EdgeSigningKey<'_>>,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Uuid, DbError> {
        let mut conn = pool.acquire().await?;
        Self::create_signed_conn(
            &mut conn,
            key,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .await
    }

    /// [`Self::create`] ATTESTED AT INSERT when `key` is given (ruling R-50):
    /// the row carries its attestation digest, the v1 edge signature over it
    /// and `signer_id = key.signer_id` (see
    /// `edge_signature::insert_attested_conn`). With `key = None` it is
    /// exactly [`Self::create`]. On a connection, because the attested INSERT
    /// runs in a savepoint.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails, and
    /// `DbError::InvalidData` if the stored row cannot be attested.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Uuid, DbError> {
        use sqlx::Acquire;
        lock_executes_target(&mut *conn, relationship, target_type, target_id).await?;
        let Some(key) = key else {
            // A savepoint, as the attested INSERT has: after a pair index
            // refusal the connection still reads.
            let mut sp = conn.begin().await?;
            let written = Self::create(
                &mut *sp,
                source_id,
                source_type,
                target_id,
                target_type,
                relationship,
                properties,
                valid_from,
                valid_to,
            )
            .await;
            return match written {
                Ok(id) => {
                    sp.commit().await?;
                    Ok(id)
                }
                Err(e) => {
                    sp.rollback().await?;
                    Err(Self::pair_refusal(conn, e, source_id, target_id, relationship).await?)
                }
            };
        };
        let a = new_attestation(
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties.unwrap_or(serde_json::json!({})),
            valid_from,
        );
        match insert_attested_conn(conn, key, a, valid_to, SymmetricGuard::None, false).await {
            Ok(row) => row.map(|row| row.id).ok_or_else(|| DbError::InvalidData {
                reason: "an unconditional attested edge INSERT returned no row".to_string(),
            }),
            Err(e) => Err(Self::pair_refusal(conn, e, source_id, target_id, relationship).await?),
        }
    }

    /// The in-force link that holds the pair key of a [`PAIR_UNIQUE_RELATIONSHIPS`]
    /// relationship, in either direction, if this SESSION can read it: row
    /// security decides, so a link hidden from the caller is `None`.
    async fn readable_pair_link(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
    ) -> Result<Option<EdgeRow>, DbError> {
        let row: Option<SymmetricRow> = sqlx::query_as(
            "-- VISIBILITY-EXEMPT: the row a WRITE of the caller's own pair collided with, \
             read under the session's row security.\n\
             SELECT id, source_id, source_type, target_id, target_type, \
                    relationship, properties, valid_from, valid_to \
               FROM edges \
              WHERE ((source_id = $1 AND target_id = $2) \
                  OR (source_id = $2 AND target_id = $1)) \
                AND relationship = ANY($3) AND valid_to IS NULL \
              LIMIT 1",
        )
        .bind(a)
        .bind(b)
        .bind(relationship_spellings(relationship))
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row.map(symmetric_edge_row))
    }

    /// `e`, or where it is a pair index's refusal and the caller can read the
    /// link in the way, the refusal that says so. `conn` must be usable: the
    /// failed INSERT ran in a savepoint of it.
    async fn pair_refusal(
        conn: &mut sqlx::PgConnection,
        e: DbError,
        a: Uuid,
        b: Uuid,
        relationship: &str,
    ) -> Result<DbError, DbError> {
        if !e.is_pair_link_refusal()
            || Self::readable_pair_link(conn, a, b, relationship)
                .await?
                .is_none()
        {
            return Ok(e);
        }
        let message = match canonical_relationship(relationship) {
            "shifted_to" => SHIFTED_TO_PAIR_REFUSAL,
            _ => ALTERNATIVE_OF_PAIR_REFUSAL,
        };
        Ok(DbError::Refused {
            kind: crate::RefusalKind::State,
            message: message.to_string(),
        })
    }

    /// The answer of a create-or-get whose INSERT failed with `e`. Where a pair
    /// index refused it and the caller can read the link in the way, that link
    /// is the answer if it states what was asked: the same ends, or for the
    /// symmetric `alternative_of` either way round, with its own ends. (Another
    /// session wrote it after the probe.) Anything else is [`Self::pair_refusal`]'s.
    pub(crate) async fn link_after_pair_refusal(
        conn: &mut sqlx::PgConnection,
        e: DbError,
        source_id: Uuid,
        target_id: Uuid,
        relationship: &str,
    ) -> Result<(EdgeRow, bool), DbError> {
        if e.is_pair_link_refusal() {
            if let Some(row) =
                Self::readable_pair_link(conn, source_id, target_id, relationship).await?
            {
                if row.source_id == source_id || is_alternative_of(relationship) {
                    return Ok((row, false));
                }
            }
        }
        Err(Self::pair_refusal(conn, e, source_id, target_id, relationship).await?)
    }

    /// Like [`create`], but if an edge with the same
    /// `(source_id, target_id, relationship)` triple already exists, returns
    /// that edge's row without inserting a duplicate. Idempotent.
    ///
    /// Returns `(EdgeRow, was_created)` where `was_created` is `true` when a
    /// new row was inserted and `false` when an existing row was returned.
    /// Mirrors `ClaimRepository::create_or_get`. Callers in API handlers gate
    /// side effects (provenance, events, DS recomputation) on `was_created`
    /// so dedup hits don't double-fire — see `routes/edges.rs::create_edge`.
    ///
    /// Uses check-then-insert in a transaction. The `edges` table has no
    /// unique index on this triple (multiple parallel edges with different
    /// `properties` are valid in the general case), so we cannot rely on
    /// `ON CONFLICT`. Two round-trips are acceptable for the ingestion
    /// path; the race window is small and edges are idempotent in practice.
    ///
    /// # Why this takes an `Acquire` rather than a `&PgPool`
    ///
    /// `edges` is tier-A under migration 077 and `edges_tenancy`'s `WITH CHECK`
    /// derives the row's tenancy from its endpoints, so on an unstamped
    /// connection this INSERT is refused on a cleanly-migrated schema (it lands
    /// in production only because of the orphan PERMISSIVE `edges_privacy`
    /// policy, which exists in no migration). A generic `Acquire` lets a
    /// converted caller pass `&mut *tx` from
    /// `ScopedPool::begin_as(author_viewer)` while the seventeen `&pool` callers
    /// compile and behave exactly as before — `&PgPool` implements `Acquire`
    /// too.
    ///
    /// `begin()` below therefore opens a real transaction when handed a pool and
    /// a **SAVEPOINT** when handed a connection already inside one, which is the
    /// property that keeps the dedup probe + INSERT atomic in both shapes
    /// without a second code path.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any database operation fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_if_not_exists(
        pool: &PgPool,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        let mut conn = pool.acquire().await?;
        Self::create_if_not_exists_conn(
            &mut conn,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .await
    }

    /// [`Self::create_if_not_exists`] on a connection the caller owns — the form
    /// a stamped transaction can reach.
    ///
    /// The pool-taking wrapper above delegates here, so there is one dedup probe
    /// and one INSERT. `begin()` opens a real transaction when this connection is
    /// not already in one and a **SAVEPOINT** when it is, which keeps the
    /// probe+INSERT atomic in both shapes.
    ///
    /// A concrete `&mut PgConnection` rather than a generic `Acquire` for the
    /// reason given on
    /// [`crate::ClaimRepository::create_with_id_if_absent_conn`]: under
    /// `#[tool_router]`'s boxed `dyn Future + Send` an `Acquire<'a>` bound fails
    /// to prove `for<'x> &'x mut PgConnection: Acquire<'x>`.
    ///
    /// # The probe matches IN-FORCE rows only (migration 120, D8)
    ///
    /// An edge's writer may now retract its own edge. If the probe also matched
    /// a RETRACTED row, a writer that retracts a link and then re-asserts the
    /// same `(source, target, relationship)` would get the retracted row back
    /// with `was_created = false`: a silent no-op that reports success and
    /// leaves no link in force. So a retracted row is not a duplicate here, and
    /// the re-assertion inserts a new in-force edge. A caller whose RE-RUN must
    /// never resurrect a retracted edge (an idempotent ingestion re-run, where
    /// the retraction was an owner's or the administrative cascade's decision)
    /// uses [`Self::create_if_absent_including_retracted_conn`] instead.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any database operation fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_if_not_exists_conn(
        conn: &mut sqlx::PgConnection,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        Self::create_if_not_exists_signed_conn(
            conn,
            None,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .await
    }

    /// [`Self::create_if_not_exists_conn`], with the edge it INSERTS attested
    /// at INSERT by `key` (ruling R-50; see [`Self::create_signed_conn`]). A
    /// dedup hit returns the existing row and writes nothing onto it.
    ///
    /// # Errors
    /// As [`Self::create_signed_conn`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_if_not_exists_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        Self::create_if_absent_conn(
            conn,
            key,
            DedupProbe::InForce,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .await
    }

    /// A public plan's `executes` edge `workflow_id -executes-> step_claim_id`
    /// for `add_step` when the session's row security would refuse an edge in
    /// the plan's group: [`Self::create_plan_members_by_definer_signed_conn`]
    /// with one member and the in-force dedup of
    /// [`Self::create_if_not_exists_signed_conn`].
    ///
    /// # Errors
    /// As [`Self::create_plan_members_by_definer_signed_conn`].
    pub async fn create_plan_member_by_definer_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        workflow_id: Uuid,
        step_claim_id: Uuid,
        properties: serde_json::Value,
        admin: Option<crate::repos::edge_signature::PlanMemberAdminAct>,
    ) -> Result<(EdgeRow, bool), DbError> {
        Self::create_plan_members_by_definer_signed_conn(
            conn,
            key,
            workflow_id,
            &[(step_claim_id, properties)],
            admin,
            false,
        )
        .await?
        .pop()
        .ok_or_else(|| DbError::InvalidData {
            reason: "the plan membership write returned no edge".to_string(),
        })
    }

    /// A public plan's `executes` edges `workflow_id -executes-> member` written
    /// through migration 414's SECURITY DEFINER `epigraph_add_plan_member`, in
    /// one call, for a session whose row security would refuse an edge in the
    /// plan's group (operator ruling 2026-12-06, option 1: since migration 413
    /// the edge is the plan's group's, and a caller the workflow gate admits by
    /// identity need not write it). Its callers: `add_step` (one member) and
    /// the workflow ingest's walk over an existing row. The definer re-checks
    /// the session principal's live workflow authority (the submitter, its
    /// operator, a delegate live-linked to either, a writer of the owner group,
    /// or, with `admin`, the audited `claims:admin` arm), stamps the plan's
    /// group, and refuses anything but members of a public plan (its head, or a
    /// row with no plan in force) that are public claims.
    ///
    /// Each member is probed first, on a savepoint of `conn`, under the same
    /// step-lineage lock as the other edge primitives: an `executes` edge from
    /// the plan in force (or, with `any_state`, in any state: the ingest's
    /// re-run never resurrects a retracted membership) is returned with
    /// `false` and nothing is written for it. The rest are attested at INSERT
    /// by `key` (ruling R-50), the digests and signatures computed here and
    /// bound by the definer (`edge_signature::insert_plan_members_by_definer_conn`).
    /// One `(row, created)` per member, in the order given.
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying the definer's refusal (`WFO07`: no live
    /// workflow authority; `WFO08`: not such a membership; `WFO01` / `WFO09`;
    /// an armed agent scope's `AGS01`), nothing written;
    /// `DbError::InvalidData` if a stored row twice failed to recompute to its
    /// signed digest.
    pub async fn create_plan_members_by_definer_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        workflow_id: Uuid,
        members: &[(Uuid, serde_json::Value)],
        admin: Option<crate::repos::edge_signature::PlanMemberAdminAct>,
        any_state: bool,
    ) -> Result<Vec<(EdgeRow, bool)>, DbError> {
        use sqlx::Acquire;
        let mut tx = conn.begin().await?;
        let probe = if any_state {
            "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path (retracted rows included).\n\
             SELECT e.id, e.properties, e.valid_from, e.valid_to \
               FROM edges e \
              WHERE e.source_id = $1 AND e.target_id = $2 AND e.relationship = 'executes' \
              LIMIT 1"
                .to_string()
        } else {
            format!(
                "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path (in-force rows).\n\
                 SELECT e.id, e.properties, e.valid_from, e.valid_to \
                   FROM edges e \
                  WHERE e.source_id = $1 AND e.target_id = $2 AND e.relationship = 'executes' \
                    AND {EDGE_IN_FORCE} \
                  LIMIT 1"
            )
        };
        let row_of = |target: Uuid,
                      (id, properties, valid_from, valid_to): (
            Uuid,
            serde_json::Value,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<chrono::DateTime<chrono::Utc>>,
        )| EdgeRow {
            id,
            source_id: workflow_id,
            source_type: "workflow".to_string(),
            target_id: target,
            target_type: "claim".to_string(),
            relationship: "executes".to_string(),
            properties,
            valid_from,
            valid_to,
        };
        let mut out: Vec<Option<(EdgeRow, bool)>> = Vec::with_capacity(members.len());
        let mut to_write = Vec::new();
        for (target, properties) in members {
            lock_executes_target(&mut tx, "executes", "claim", *target).await?;
            #[allow(clippy::type_complexity)]
            let existing: Option<(
                Uuid,
                serde_json::Value,
                Option<chrono::DateTime<chrono::Utc>>,
                Option<chrono::DateTime<chrono::Utc>>,
            )> = sqlx::query_as(&probe)
                .bind(workflow_id)
                .bind(*target)
                .fetch_optional(&mut *tx)
                .await?;
            match existing {
                Some(r) => out.push(Some((row_of(*target, r), false))),
                None => {
                    out.push(None);
                    to_write.push(new_attestation(
                        workflow_id,
                        "workflow",
                        *target,
                        "claim",
                        "executes",
                        properties.clone(),
                        None,
                    ));
                }
            }
        }
        let written = crate::repos::edge_signature::insert_plan_members_by_definer_conn(
            &mut tx,
            key,
            workflow_id,
            to_write,
            admin,
            any_state,
        )
        .await?;
        let mut result = Vec::with_capacity(members.len());
        for ((target, _), slot) in members.iter().zip(out) {
            if let Some(hit) = slot {
                result.push(hit);
            } else if let Some(row) = written.iter().find(|r| r.target_id == *target) {
                result.push((row.clone(), true));
            } else {
                // The definer's own dedup found an edge the probe above did
                // not (one written since): read it back.
                let r = sqlx::query_as(&probe)
                    .bind(workflow_id)
                    .bind(*target)
                    .fetch_one(&mut *tx)
                    .await?;
                result.push((row_of(*target, r), false));
            }
        }
        tx.commit().await?;
        Ok(result)
    }

    /// Remove the `step_follows` link(s) `source_id -> target_id` of plan
    /// `workflow_id` that the source claim's group owns, through migration
    /// 482's SECURITY DEFINER `epigraph_remove_plan_step_link`: the twin of
    /// [`Self::create_plan_claim_link_signed_conn`], on the same live workflow
    /// authority and the same rule for the source. It withdraws the edge-keyed
    /// BBAs as [`Self::withdraw_edge_bbas_conn`] does and records the act.
    /// Returns how many it removed; a link another group owns is not counted.
    ///
    /// For `add_step`'s rewire only, after the workflow gate and after the
    /// links the session itself may delete are gone.
    ///
    /// # Errors
    /// The definer's refusal (`WFO01` / `WFO07` / `LNK01` / `AGS01`, 42501;
    /// `WFO08`, 22023: a claim outside the plan, a source with no team, or a
    /// pair another workflow row executes), nothing removed.
    pub async fn remove_plan_step_link_conn(
        conn: &mut sqlx::PgConnection,
        workflow_id: Uuid,
        source_id: Uuid,
        target_id: Uuid,
        admin: Option<crate::repos::edge_signature::PlanMemberAdminAct>,
    ) -> Result<u64, DbError> {
        let removed: i64 =
            sqlx::query_scalar("SELECT public.epigraph_remove_plan_step_link($1, $2, $3, $4, $5)")
                .bind(workflow_id)
                .bind(source_id)
                .bind(target_id)
                .bind(admin.map(|a| a.client_id))
                .bind(admin.map(|a| a.token_jti))
                .fetch_one(&mut *conn)
                .await?;
        Ok(u64::try_from(removed).unwrap_or(0))
    }

    /// One link a workflow edit writes between two claims of plan `workflow_id`
    /// (`decomposes_to`, `step_follows`, `phase_follows`, or a cross-reference
    /// of a workflow extraction): the ordinary INSERT on the caller's stamp
    /// wherever row security admits it. Where it would refuse with `LNK01`
    /// (both claims public, the source owned by a team or person this session
    /// does not write for, migration 482), the link goes through 482's SECURITY
    /// DEFINER `epigraph_add_plan_claim_link`, which re-checks the session
    /// principal's live workflow authority (a writer of the plan's owner
    /// group, or, with `admin`, the audited `claims:admin` arm) and that the
    /// source is the plan's own claim, and stamps the source claim's group.
    /// That authority covers the plan's order and nesting; any other link takes
    /// a writer of the source claim's group, or the admin arm (523).
    ///
    /// For the workflow tools' own plan edits only, after the workflow gate and
    /// after both ends' `executes` edges are written. Never for a link tool,
    /// whose `LNK01` stands.
    ///
    /// The dedup is [`Self::create_if_not_exists_signed_conn`]'s, or with
    /// `any_state` [`Self::create_if_absent_including_retracted_signed_conn`]'s.
    /// Returns the row and whether it was written.
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying the definer's refusal (`WFO07`: no live
    /// workflow authority; `LNK01`: the source is not the plan's own claim,
    /// or the link is not the plan's structure and the caller does not write
    /// for the source's group;
    /// `WFO08`: an end outside the plan; `WFO01` / `WFO09` / `AGS01`), nothing
    /// written; otherwise as [`Self::create_signed_conn`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_plan_claim_link_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        workflow_id: Uuid,
        source_id: Uuid,
        target_id: Uuid,
        relationship: &str,
        properties: serde_json::Value,
        admin: Option<crate::repos::edge_signature::PlanMemberAdminAct>,
        any_state: bool,
    ) -> Result<(EdgeRow, bool), DbError> {
        let refused = !Self::link_sources_not_written(&mut *conn, &[source_id])
            .await?
            .is_empty()
            // VISIBILITY-EXEMPT: the write path's own test of the target's
            // visibility; a link to a private claim is that claim's group's.
            && sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM claims WHERE id = $1 AND visibility = 'public')",
            )
            .bind(target_id)
            .fetch_one(&mut *conn)
            .await?;
        if refused {
            return crate::repos::edge_signature::insert_plan_claim_link_by_definer_conn(
                conn,
                key,
                workflow_id,
                new_attestation(
                    source_id,
                    "claim",
                    target_id,
                    "claim",
                    relationship,
                    properties,
                    None,
                ),
                admin,
                any_state,
            )
            .await;
        }
        Self::create_if_absent_conn(
            conn,
            key,
            if any_state {
                DedupProbe::AnyState
            } else {
                DedupProbe::InForce
            },
            source_id,
            "claim",
            target_id,
            "claim",
            relationship,
            Some(properties),
            None,
            None,
        )
        .await
    }

    /// [`Self::create_if_absent_including_retracted_conn`] on a pool.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any database operation fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_if_absent_including_retracted(
        pool: &PgPool,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        let mut conn = pool.acquire().await?;
        Self::create_if_absent_including_retracted_conn(
            &mut conn,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .await
    }

    /// Like [`Self::create_if_not_exists_conn`], but a RETRACTED row with the
    /// same `(source, target, relationship)` also counts as present: nothing is
    /// inserted and that row is returned with `was_created = false`.
    ///
    /// For an idempotent RE-RUN of a structural writer (document and workflow
    /// ingestion, claim decomposition) whose edge may since have been retracted
    /// by its owner or by the administrative cascade (a dedup collision, a
    /// supersede migration): re-running the ingestion must not resurrect that
    /// decision. It is the behaviour every caller had before migration 120.
    /// Never use it for a caller's own ASSERTION (a link tool, the HTTP create
    /// route): there it turns "retract, then link again" into a silent no-op.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any database operation fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_if_absent_including_retracted_conn(
        conn: &mut sqlx::PgConnection,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        Self::create_if_absent_including_retracted_signed_conn(
            conn,
            None,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .await
    }

    /// [`Self::create_if_absent_including_retracted_conn`], with the edge it
    /// INSERTS attested at INSERT by `key` (ruling R-50; see
    /// [`Self::create_signed_conn`]). A dedup hit returns the existing row and
    /// writes nothing onto it.
    ///
    /// # Errors
    /// As [`Self::create_signed_conn`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_if_absent_including_retracted_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        Self::create_if_absent_conn(
            conn,
            key,
            DedupProbe::AnyState,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .await
    }

    /// The document ingest's dedup for a MARKED edge written by principal `by`
    /// (`crate::create_ingest_written_edge_if_absent_conn` is its only
    /// caller): one row of the fact PER INGEST PRINCIPAL, attested at INSERT
    /// by `key` as [`Self::create_if_absent_including_retracted_signed_conn`].
    ///
    /// A row of `(source, target, relationship)` stops the write, and is
    /// returned, when it is
    ///
    /// * marked by `by`, in any state: the same principal wrote the fact
    ///   already (a retracted one is never resurrected);
    /// * retracted, whoever wrote it: a retraction (an operator's author
    ///   replacement, an owner's withdrawal) withholds the fact from every
    ///   later ingest, as one shared row did;
    /// * unmarked (a legacy row, or one another path wrote): the walk
    ///   deduplicates onto it, as before.
    ///
    /// An in-force row marked by ANOTHER principal does not stop it: that
    /// principal's ingest said the fact, and this one says it again on its
    /// own row, which a reader ties to this ingest's other edges by `by`.
    /// When several rows stop it, the returned one is `by`'s own if any, then
    /// an in-force one, then the oldest.
    ///
    /// # Errors
    /// As [`Self::create_signed_conn`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_if_absent_for_ingest_principal_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        by: Uuid,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
    ) -> Result<(EdgeRow, bool), DbError> {
        Self::create_if_absent_conn(
            conn,
            key,
            DedupProbe::IngestPrincipal(by),
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            None,
            None,
        )
        .await
    }

    /// Does the SESSION own edge `id` (its owner or co-owner is in the
    /// session's writable set)? The `owned_by_caller` a link tool or the HTTP
    /// create route reports next to a created or re-asserted edge: after
    /// migration 120 a re-assertion of another writer's edge returns THEIR edge,
    /// which this caller can neither patch, retract nor delete.
    ///
    /// Run it on the same stamped connection as the write. An unstamped or
    /// bypass session has an empty writable set and gets `false`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    pub async fn owned_by_session<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar::<_, bool>(
            "-- VISIBILITY-EXEMPT: an ownership test, not a read. It answers only \
             whether the SESSION's writable set holds the edge's owner or \
             co-owner, and a writable group is always a readable one, so it says \
             nothing about an edge this session cannot already see.\n\
             SELECT EXISTS (SELECT 1 FROM edges e \
                             WHERE e.id = $1 \
                               AND (e.owner_group_id = ANY (public.epigraph_writable_groups()) \
                                    OR e.co_owner_group_id \
                                       = ANY (public.epigraph_writable_groups())))",
        )
        .bind(id)
        .fetch_one(executor)
        .await?)
    }

    /// The group an edge INSERTed on this connection now would record as its
    /// writer: `public.epigraph_writer_group()` (migration 114), the function
    /// migration 120's trigger stamps `writer_group_id` from. `None` means the
    /// edge would land with no writer group.
    ///
    /// Run it on a connection stamped exactly like the write (the same
    /// viewer, `ScopedPool::begin_as`). It reads only the session's own
    /// identity, so it discloses nothing the session could not already see.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    pub async fn session_writer_group<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<Option<Uuid>, DbError> {
        Ok(
            sqlx::query_scalar::<_, Option<Uuid>>("SELECT public.epigraph_writer_group()")
                .fetch_one(executor)
                .await?,
        )
    }

    /// Whether `parent` has an in-force `decomposes_to` edge to `child` (to
    /// any claim when `child` is `None`), asked through migration 379's
    /// existence-only definer `public.epigraph_decomposition_exists`, which
    /// reads `edges` whatever row security lets this connection see.
    ///
    /// `None` when the session does not WRITE `parent` (115's
    /// `epigraph_session_writes_node`): the definer answers nothing about a
    /// parent the caller can only read, so the caller keeps its own
    /// row-security-visible probe. Run it on a connection stamped for the
    /// session whose writable set should decide (`ScopedPool::read_as` /
    /// `begin_as`). One bit; never an id, a count or an owner.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails (42883 on a database
    /// without migration 379).
    pub async fn decomposition_exists<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        parent: Uuid,
        child: Option<Uuid>,
    ) -> Result<Option<bool>, DbError> {
        Ok(sqlx::query_scalar::<_, Option<bool>>(
            "SELECT public.epigraph_decomposition_exists($1, $2)",
        )
        .bind(parent)
        .bind(child)
        .fetch_one(executor)
        .await?)
    }

    /// The members of `parents` for which [`Self::decomposition_exists`]
    /// (with no child) answers `true`, in one statement. A parent the session
    /// does not write (the definer's NULL) and one with no in-force
    /// decomposition are both absent.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn decomposed_parents_by_definer<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        parents: &[Uuid],
    ) -> Result<std::collections::HashSet<Uuid>, DbError> {
        if parents.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        let rows: Vec<Uuid> = sqlx::query_scalar(
            "SELECT p.id FROM unnest($1::uuid[]) AS p(id) \
              WHERE public.epigraph_decomposition_exists(p.id) IS TRUE",
        )
        .bind(parents)
        .fetch_all(executor)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// The members of `claims` from which this session cannot write a link to
    /// another public claim: public, owned by a real group, and that group not
    /// one the session, or its live human operator (migration 392), writes
    /// (migration 482, `LNK01`). For a batch writer that
    /// would otherwise pay for work the database then refuses. Empty on a
    /// privileged session. Run it on a connection stamped for the session that
    /// will write.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn link_sources_not_written<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        claims: &[Uuid],
    ) -> Result<std::collections::HashSet<Uuid>, DbError> {
        if claims.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        // VISIBILITY-EXEMPT: keyed on the caller's own ids and public rows
        // only; it answers which of them the session's writable groups own.
        let rows: Vec<Uuid> = sqlx::query_scalar(
            "SELECT c.id FROM claims c \
              WHERE c.id = ANY($1) AND c.visibility = 'public' \
                AND c.owner_group_id NOT IN ('00000000-0000-0000-0000-000000000000'::uuid, \
                                             '00000000-0000-0000-0000-00000000dead'::uuid) \
                AND (c.owner_group_id = ANY (public.epigraph_writable_groups())) IS NOT TRUE \
                AND (c.owner_group_id = \
                     ANY (public.epigraph_session_operator_teams(NULL::text[]))) IS NOT TRUE \
                AND NOT public.epigraph_bypass()",
        )
        .bind(claims)
        .fetch_all(executor)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// The one dedup probe + INSERT behind [`Self::create_if_not_exists_conn`]
    /// and [`Self::create_if_absent_including_retracted_conn`].
    ///
    /// `alternative_of` is symmetric and a pair holds one, so a stored one is
    /// the answer either way round, with its own ends; every other
    /// relationship matches its own direction only.
    #[allow(clippy::too_many_arguments)]
    async fn create_if_absent_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        probe: DedupProbe,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        use sqlx::Acquire;
        let mut tx = conn.begin().await?;
        lock_executes_target(&mut tx, relationship, target_type, target_id).await?;
        if probe == DedupProbe::InForce {
            lock_link_endpoints(&mut tx, (source_id, source_type), (target_id, target_type))
                .await?;
        }

        // VISIBILITY-EXEMPT (both spellings): dedup probe inside a WRITE path
        // (`create_or_get`). It must see an existing edge regardless of who is
        // asking, or the "get" half silently becomes "create" and the table
        // grows a duplicate every time a caller without read access re-asserts
        // a link that is already there. PR-16 owns the write-side authorization
        // that decides whether the caller may create the edge at all.
        let counts = write_sees_sql("e");
        let ends = if is_alternative_of(relationship) {
            "((e.source_id = $1 AND e.target_id = $2) OR (e.source_id = $2 AND e.target_id = $1))"
        } else {
            "e.source_id = $1 AND e.target_id = $2"
        };
        let sql = match probe {
            DedupProbe::InForce => format!(
                "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path (in-force rows).\n\
                 SELECT e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                        e.relationship, e.properties, e.valid_from, e.valid_to, \
                        e.candidate_state = 'candidate' \
                   FROM edges e \
                  WHERE {ends} AND e.relationship = ANY($3) \
                    AND {EDGE_IN_FORCE} AND {counts} \
                  ORDER BY (e.candidate_state <> 'committed') \
                  LIMIT 1"
            ),
            DedupProbe::AnyState => format!(
                "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path \
                 (retracted rows included).\n\
                 SELECT e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                        e.relationship, e.properties, e.valid_from, e.valid_to, \
                        e.candidate_state = 'candidate' \
                   FROM edges e \
                  WHERE {ends} AND e.relationship = ANY($3) \
                    AND {counts} \
                  ORDER BY (e.candidate_state <> 'committed'), (e.valid_to IS NULL OR e.valid_to > now()) DESC, e.created_at, e.id \
                  LIMIT 1"
            ),
            DedupProbe::IngestPrincipal(_) => {
                let by = crate::repos::ingest_written::ingest_written_by_sql("e");
                let marked = crate::repos::ingest_written::ingest_written_edge_sql("e");
                let stops = crate::repos::ingest_written::earlier_row_stops_ingest_sql("e", "$4");
                format!(
                    "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path (one row of the \
                     fact per ingest principal; retracted and unmarked rows stop it, a \
                     declined naming does not).\n\
                     SELECT e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                            e.relationship, e.properties, e.valid_from, e.valid_to, \
                            e.candidate_state = 'candidate' \
                       FROM edges e \
                      WHERE {ends} AND e.relationship = ANY($3) \
                        AND {counts} \
                        AND ({stops} OR NOT {marked}) \
                      ORDER BY COALESCE({by} = $4, false) DESC, {EDGE_IN_FORCE} DESC, \
                               e.created_at, e.id \
                      LIMIT 1"
                )
            }
        };
        #[allow(clippy::type_complexity)]
        let existing: Option<(
            Uuid,
            Uuid,
            String,
            Uuid,
            String,
            String,
            serde_json::Value,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<chrono::DateTime<chrono::Utc>>,
            bool,
        )> = {
            let mut last_look =
                probe != DedupProbe::InForce || source_type != "claim" || target_type != "claim";
            loop {
                let q = sqlx::query_as(&sql)
                    .bind(source_id)
                    .bind(target_id)
                    .bind(relationship_spellings(relationship));
                let found = match probe {
                    DedupProbe::IngestPrincipal(by) => q.bind(by.to_string()),
                    DedupProbe::InForce | DedupProbe::AnyState => q,
                }
                .fetch_optional(&mut *tx)
                .await?;
                if found.is_some() || last_look {
                    break found;
                }
                // Another writer may be storing this very link.
                let fact = link_fact_key(source_id, target_id, relationship);
                lock_link_fact(&mut tx, &fact).await?;
                last_look = true;
            }
        };

        if let Some(row) = existing {
            // A caller asserting the link (`InForce`) is told it waits for
            // review. An ingest re-run converges on the waiting row instead,
            // so one link never fails a document; the row stays a candidate.
            if row.9 && probe == DedupProbe::InForce {
                return Err(DbError::waiting_candidate("link", row.0));
            }
            tx.commit().await?;
            return Ok((
                EdgeRow {
                    id: row.0,
                    source_id: row.1,
                    source_type: row.2,
                    target_id: row.3,
                    target_type: row.4,
                    relationship: row.5,
                    properties: row.6,
                    valid_from: row.7,
                    valid_to: row.8,
                },
                false,
            ));
        }

        let properties = properties.unwrap_or(serde_json::json!({}));
        let relationship = canonical_relationship(relationship);
        if let Some(key) = key {
            let a = new_attestation(
                source_id,
                source_type,
                target_id,
                target_type,
                relationship,
                properties,
                valid_from,
            );
            return match insert_attested_conn(
                &mut tx,
                key,
                a,
                valid_to,
                SymmetricGuard::None,
                false,
            )
            .await
            {
                Ok(row) => {
                    let row = row.ok_or_else(|| DbError::InvalidData {
                        reason: "an unconditional attested edge INSERT returned no row".to_string(),
                    })?;
                    tx.commit().await?;
                    Ok((row, true))
                }
                Err(e) => {
                    tx.rollback().await?;
                    Self::link_after_pair_refusal(conn, e, source_id, target_id, relationship).await
                }
            };
        }
        crate::relation_types::check(relationship, source_type, target_type)?;
        let row = sqlx::query!(
            r#"
            INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties, valid_from, valid_to)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING id, source_id, source_type, target_id, target_type, relationship, properties, valid_from, valid_to
            "#,
            source_id,
            source_type,
            target_id,
            target_type,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .fetch_one(&mut *tx)
        .await;
        let row = match row {
            Ok(row) => row,
            Err(e) => {
                tx.rollback().await?;
                return Self::link_after_pair_refusal(
                    conn,
                    e.into(),
                    source_id,
                    target_id,
                    relationship,
                )
                .await;
            }
        };
        tx.commit().await?;
        Ok((
            EdgeRow {
                id: row.id,
                source_id: row.source_id,
                source_type: row.source_type,
                target_id: row.target_id,
                target_type: row.target_type,
                relationship: row.relationship,
                properties: row.properties,
                valid_from: row.valid_from,
                valid_to: row.valid_to,
            },
            true,
        ))
    }

    /// Write the `paper -processed_by-> agent` pipeline stamp for `pipeline`,
    /// unless that exact stamp is already on the paper for that agent. Returns
    /// `true` when a new edge was inserted.
    ///
    /// The stamp is part of the dedup key. [`Self::create_if_not_exists_conn`]
    /// dedups on `(source_id, target_id, relationship)` only. When the ingest
    /// tools used it, a chunked ingest's second chapter (`...:ch3` after
    /// `...:ch1`) found the first chapter's edge and wrote nothing. The paper
    /// then carried one stamp however many chapters landed, so
    /// `check_already_ingested(pipeline_version = "...:ch3")` answered false for
    /// an ingested chapter (G8 review, backlog 02653c4a). With the stamp in the
    /// key, each chunk writes its own edge and a re-run of the same chunk
    /// writes none. No unique index constrains the triple (migrations 017, 018
    /// and 053 dropped it), so parallel `processed_by` edges are legal.
    ///
    /// Takes the caller's connection so the stamp commits in the same
    /// transaction as the walk that earned it. `begin()` opens a SAVEPOINT
    /// inside that transaction, keeping the probe and the INSERT atomic, as in
    /// [`Self::create_if_not_exists_conn`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any database operation fails.
    #[instrument(skip(conn))]
    pub async fn create_processed_by_stamp_if_absent_conn(
        conn: &mut sqlx::PgConnection,
        paper_id: Uuid,
        agent_id: Uuid,
        pipeline: &str,
        tool: &str,
    ) -> Result<bool, DbError> {
        Self::create_processed_by_stamp_if_absent_signed_conn(
            conn, None, paper_id, agent_id, pipeline, tool,
        )
        .await
    }

    /// [`Self::create_processed_by_stamp_if_absent_conn`], with the stamp it
    /// INSERTS attested at INSERT by `key` (ruling R-50; see
    /// [`Self::create_signed_conn`]).
    ///
    /// # Errors
    /// As [`Self::create_signed_conn`].
    #[instrument(skip(conn, key))]
    pub async fn create_processed_by_stamp_if_absent_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        paper_id: Uuid,
        agent_id: Uuid,
        pipeline: &str,
        tool: &str,
    ) -> Result<bool, DbError> {
        use sqlx::Acquire;
        let mut tx = conn.begin().await?;

        let existing = sqlx::query_scalar::<_, Uuid>(
            "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path, for the reason \
             given on `create_if_not_exists_conn`: it must see an existing stamp \
             whoever is asking, or every re-run writes a duplicate.\n\
             SELECT id FROM edges \
             WHERE source_id = $1 AND source_type = 'paper' \
               AND target_id = $2 AND relationship = 'processed_by' \
               AND properties ->> 'pipeline' = $3 \
             LIMIT 1",
        )
        .bind(paper_id)
        .bind(agent_id)
        .bind(pipeline)
        .fetch_optional(&mut *tx)
        .await?;

        if existing.is_some() {
            tx.commit().await?;
            return Ok(false);
        }

        Self::create_signed_conn(
            &mut tx,
            key,
            paper_id,
            "paper",
            agent_id,
            "agent",
            "processed_by",
            Some(serde_json::json!({ "pipeline": pipeline, "tool": tool })),
            None,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Insert a `relationship` edge between `a` and `b` (both `claim`-typed),
    /// skipping the insert when an edge with the same relationship already
    /// connects the two in EITHER direction.
    ///
    /// This is the single home for the cross-source matcher's edge-write SQL:
    /// the `Policy::write_edge` body in `epigraph-engine` and the
    /// `decide_match_candidate` PROMOTE arm in `epigraph-mcp` both route
    /// through it so the dedup form lives in one place. The existence check is
    /// **bidirectional** — `(a,b)` and `(b,a)` with the same `relationship`
    /// count as the same edge — because CORROBORATES is semantically symmetric
    /// even though the row preserves the caller's `a,b` ordering (we do NOT
    /// canonicalize).
    ///
    /// Returns `true` when a new row was inserted, `false` on a dedup hit.
    ///
    /// The probe matches a row in ANY state, a retracted one included: a
    /// matcher promotion over a pair whose matcher edge was retracted stays a
    /// dedup hit, as the matcher's retirement path expects. The link tools'
    /// forms ([`Self::create_symmetric_if_absent_returning_conn`],
    /// [`Self::create_symmetric_if_absent_oriented_conn`]) match rows in force
    /// only (migration 120), so a writer's retract-then-relink is a new edge.
    ///
    /// Single-statement `INSERT … SELECT … WHERE NOT EXISTS`, with
    /// `ON CONFLICT DO NOTHING` behind it.
    ///
    /// # The guard is the fast path; migration 090 is what makes the answer true
    ///
    /// The `NOT EXISTS` read is not a lock. Two concurrent promote decisions
    /// over the same pair both observe an empty guard and both insert, and
    /// nothing in the schema used to stop the second one — the old note here
    /// said there was "no constraint to infer on" because migrations 017/018
    /// dropped the unique triple index. Migration 090 adds one:
    /// `edges_symmetric_relationship_uniq`, over
    /// `(LEAST(source,target), GREATEST(source,target), relationship)`, keyed on
    /// the same `(pair + properties->>'source' = 'cross_source_matcher')`
    /// identity `MatchCandidateRepo::retire` already uses and restricted to
    /// in-force claim-claim rows. Migration 175 re-keys it on
    /// `lower(relationship)`, so a legacy `CORROBORATES` and a canonical
    /// `corroborates` matcher row over one pair are one key.
    ///
    /// For rows stored in the lower-case or UPPER-case spelling (the two
    /// [`relationship_spellings`] returns, which this guard matches) the index
    /// predicate is a strict SUBSET of what this guard blocks, so it can only
    /// ever reject a row the guard would have rejected too if it had seen it —
    /// and an operator-authored edge over the same pair is untouched, which is
    /// what keeps this a dedup repair rather than a change to what
    /// `POST /edges` may write. A MIXED-case in-force matcher row (e.g.
    /// `Corroborates`; no matcher writer ever produced one) is the exception:
    /// the guard misses it and the index swallows the insert, so this form
    /// reports a dedup hit and the `_returning` / `_oriented` / `_full` forms'
    /// post-conflict probe finds no row and errors. The operator case-fold
    /// (`docs/runbooks/edge-relationship-casefold.sql`) rewrites mixed-case rows
    /// to lower case, which closes that window.
    ///
    /// The second case it covers is why this is a FORCE precondition
    /// (`D-PR17-read-guards-widen-under-rls`): 072 arm (d)'s no-widening rule
    /// lets an edge keep a group stamp after both of its endpoints become
    /// public, so a writer can see the endpoints and not the edge. The guard
    /// then permits a second row for the pair; the index refuses it. Latent
    /// until plan §9.2 step 11d, because until then the application connects as
    /// a role no policy applies to.
    ///
    /// `DO NOTHING` is **bare**, with no arbiter inference: inference against a
    /// partial expression index must imply the index predicate exactly, and a
    /// mismatch is a runtime error out of this `sqlx::query` that no compile
    /// step sees. Bare `DO NOTHING` also covers
    /// `edges_alternative_of_symmetric_uniq` for free. It suppresses unique and
    /// exclusion violations only — 074's tenancy RAISE and `edges_validate_refs`
    /// still propagate, which is what keeps this write fail-closed.
    ///
    /// The matcher's `are_all_current` guard stays at the MCP call site; this
    /// method is purely the write.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool, properties))]
    pub async fn create_symmetric_if_absent(
        pool: &PgPool,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<bool, DbError> {
        let mut conn = pool.acquire().await?;
        Self::create_symmetric_if_absent_conn(&mut conn, a, b, relationship, properties).await
    }

    /// [`Self::create_symmetric_if_absent`] on a connection the caller owns,
    /// so a matcher promotion can write its edge on the SAME transaction as
    /// the candidate's status flip (`MatchCandidateRepo::promote_if_pending_conn`).
    /// The pool-taking function above delegates here, so there is one INSERT.
    ///
    /// Same any-state dedup as the pool form (no `EDGE_IN_FORCE` clause): a
    /// matcher promotion over a pair whose matcher edge was retracted stays a
    /// dedup hit. Do not swap in [`Self::create_symmetric_if_absent_returning_conn`],
    /// which matches rows in force only (migration 120).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, properties))]
    pub async fn create_symmetric_if_absent_conn(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<bool, DbError> {
        Self::create_symmetric_if_absent_signed_conn(conn, None, a, b, relationship, properties)
            .await
    }

    /// [`Self::create_symmetric_if_absent_conn`], with the edge it INSERTS
    /// attested at INSERT by `key` (see [`Self::create_signed_conn`]). The
    /// same ANY-STATE dedup and the same bare `ON CONFLICT DO NOTHING`
    /// (migration 090's index) as the unsigned form; a dedup hit writes
    /// nothing and returns `false`.
    ///
    /// # Errors
    /// As [`Self::create_symmetric_if_absent_conn`], and
    /// `DbError::InvalidData` if the stored row cannot be attested.
    #[instrument(skip(conn, key, properties))]
    pub async fn create_symmetric_if_absent_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<bool, DbError> {
        lock_symmetric_link(conn, a, b, relationship).await?;
        if let Some(key) = key {
            let att = new_attestation(a, "claim", b, "claim", relationship, properties, None);
            let inserted =
                insert_attested_conn(conn, key, att, None, SymmetricGuard::AnyState, true)
                    .await?
                    .is_some();
            if !inserted {
                Self::refuse_waiting_link(conn, a, b, relationship, true).await?;
            }
            return Ok(inserted);
        }
        crate::relation_types::check(relationship, "claim", "claim")?;
        let counts = write_sees_sql("edges");
        let result = sqlx::query(&format!(
            "INSERT INTO edges (source_id, source_type, target_id, target_type,
                                relationship, properties)
             SELECT $1, 'claim', $2, 'claim', $3, $4
             WHERE NOT EXISTS (
                 SELECT 1 FROM edges
                 WHERE ((source_id = $1 AND target_id = $2)
                     OR (source_id = $2 AND target_id = $1))
                   AND relationship = ANY($5)
                   AND {counts}
             )
             ON CONFLICT DO NOTHING"
        ))
        .bind(a)
        .bind(b)
        .bind(canonical_relationship(relationship))
        .bind(Json(properties))
        .bind(relationship_spellings(relationship))
        .execute(&mut *conn)
        .await?;

        let inserted = result.rows_affected() > 0;
        if !inserted {
            Self::refuse_waiting_link(conn, a, b, relationship, true).await?;
        }
        Ok(inserted)
    }

    /// Refuse a live write of the claim link `a -relationship-> b` (either
    /// direction when `symmetric`) when the only such link in force this
    /// session can see is a candidate waiting for review that this session
    /// could decide ([`write_sees_sql`]).
    async fn refuse_waiting_link(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        symmetric: bool,
    ) -> Result<(), DbError> {
        let counts = write_sees_sql("edges");
        let probe = format!(
            "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path; row security on the \
             caller's session decides which rows it sees.\n\
             SELECT id, candidate_state = 'candidate' FROM edges \
              WHERE ((source_id = $1 AND target_id = $2) \
                  OR ($4 AND source_id = $2 AND target_id = $1)) \
                AND source_type = 'claim' AND target_type = 'claim' \
                AND relationship = ANY($3) \
                AND {EDGE_IN_FORCE_UNALIASED} AND {counts} \
              ORDER BY (candidate_state <> 'committed') LIMIT 1"
        );
        let existing: Option<(Uuid, bool)> = sqlx::query_as(&probe)
            .bind(a)
            .bind(b)
            .bind(relationship_spellings(relationship))
            .bind(symmetric)
            .fetch_optional(&mut *conn)
            .await?;
        match existing {
            Some((id, true)) => Err(DbError::waiting_candidate("link", id)),
            _ => Ok(()),
        }
    }

    /// The waiting-candidate check of the deduplicating creates, for a writer
    /// that inserts unconditionally (`POST /api/v1/edges` without
    /// `if_not_exists`, which may repeat a committed link): refuses the live
    /// write of a claim link that is waiting for the writer's own review.
    /// Takes both endpoints' link locks first, as those creates do, so the
    /// INSERT that follows waits for a commit of either end that is open.
    ///
    /// # Errors
    /// `DbError::Refused` (state, [`DbError::waiting_candidate_id`]) when the
    /// link waits; `DbError::QueryFailed` if a statement fails.
    pub async fn refuse_waiting_claim_link_conn(
        conn: &mut sqlx::PgConnection,
        source_id: Uuid,
        target_id: Uuid,
        relationship: &str,
    ) -> Result<(), DbError> {
        lock_link_endpoints(conn, (source_id, "claim"), (target_id, "claim")).await?;
        Self::refuse_waiting_link(conn, source_id, target_id, relationship, false).await
    }

    /// Symmetric idempotent create that also returns the edge id.
    ///
    /// Same bidirectional-dedup contract as [`Self::create_symmetric_if_absent`]
    /// (`(a,b)` and `(b,a)` with the same `relationship` are one edge), but
    /// returns `(edge_id, was_created)` so a caller can echo the id back:
    /// `was_created = true` with the freshly-inserted id, or `false` with the
    /// id of the pre-existing symmetric edge. Purpose-built for the
    /// `link_alternative` MCP tool over `alternative_of` (migration 042's
    /// `edges_alternative_of_symmetric_uniq`, narrowed to rows in force by 091).
    /// Runtime `sqlx::query*` — no `.sqlx/` prepared-cache entry.
    ///
    /// Carries the same bare `ON CONFLICT DO NOTHING` as
    /// [`Self::create_symmetric_if_absent`], and see that function for why the
    /// constraint rather than the guard is what makes the answer true. The
    /// arbiter here is migration 042's `edges_alternative_of_symmetric_uniq`
    /// (narrowed by 091), not 090 — `alternative_of` is outside 090's predicate.
    ///
    /// WHAT THE `DO NOTHING` IS AND IS NOT PROVED TO DO. When the conflicting
    /// row is visible to this connection the dedup-hit branch below reads it and
    /// the concurrent-duplicate case resolves to `(existing_id, false)` instead
    /// of a 23505 the caller maps to an internal error. When it is NOT visible,
    /// one error is traded for another, not for an answer. There is no test over
    /// this function or over its one caller, so both halves are asserted by
    /// inspection; the change is conservative because every pre-change path is
    /// unchanged.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails. On the
    /// dedup-hit branch that includes the case where the conflicting edge is not
    /// visible to this connection and there is no id to return. Note what does
    /// the filtering and when: the probe below is annotated
    /// `VISIBILITY-EXEMPT` and carries no `Viewer` splice, so it is unfiltered
    /// on the role the application connects as TODAY and becomes filtered by the
    /// database policy only from plan §9.2 step 11d, at which point that branch
    /// yields `RowNotFound`. That is a loud failure rather than a wrong answer.
    #[instrument(skip(pool, properties))]
    pub async fn create_symmetric_if_absent_returning(
        pool: &PgPool,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<(Uuid, bool), DbError> {
        let mut conn = pool.acquire().await?;
        Self::create_symmetric_if_absent_returning_conn(&mut conn, a, b, relationship, properties)
            .await
    }

    /// [`Self::create_symmetric_if_absent_returning`] on a connection the caller
    /// owns: the form an author-stamped transaction can reach. The pool-taking
    /// function above delegates here, so there is one INSERT and one dedup probe.
    ///
    /// On a stamped transaction the dedup-hit probe is filtered by
    /// `edges_tenancy`'s USING. A conflicting edge this connection cannot see
    /// therefore still yields `RowNotFound` (a loud error), exactly as the pool
    /// form's doc describes. It is never a wrong answer.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, properties))]
    pub async fn create_symmetric_if_absent_returning_conn(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<(Uuid, bool), DbError> {
        Self::create_symmetric_if_absent_returning_signed_conn(
            conn,
            None,
            a,
            b,
            "claim",
            relationship,
            properties,
        )
        .await
    }

    /// [`Self::create_symmetric_if_absent_returning_conn`], with the edge it
    /// INSERTS attested at INSERT by `key` (ruling R-50; see
    /// [`Self::create_signed_conn`]). A dedup hit writes nothing.
    ///
    /// Both endpoints are of `endpoint_type`: `"claim"` for the claim links,
    /// `"workflow"` for the symmetric workflow references (`related_to` and a
    /// workflow `alternative_of`, backlog 41d7b27a). The dedup matches the
    /// unordered pair by id alone, as before (ids are unique across tables).
    ///
    /// # Errors
    /// As [`Self::create_symmetric_if_absent_returning`], and
    /// `DbError::InvalidData` if the stored row cannot be attested.
    #[instrument(skip(conn, key, properties))]
    pub async fn create_symmetric_if_absent_returning_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        a: Uuid,
        b: Uuid,
        endpoint_type: &str,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<(Uuid, bool), DbError> {
        lock_link_endpoints(conn, (a, endpoint_type), (b, endpoint_type)).await?;
        if let Some(key) = key {
            let att = new_attestation(
                a,
                endpoint_type,
                b,
                endpoint_type,
                relationship,
                properties,
                None,
            );
            if let Some(row) =
                insert_attested_conn(conn, key, att, None, SymmetricGuard::InForce, true).await?
            {
                return Ok((row.id, true));
            }
            return Self::symmetric_in_force_id(conn, a, b, relationship).await;
        }
        crate::relation_types::check(relationship, endpoint_type, endpoint_type)?;
        // In force only (migration 120): a retracted link asserted again is a
        // new edge, never a silent `false` onto the retracted row. 091's
        // `edges_alternative_of_symmetric_uniq` covers `valid_to IS NULL` rows
        // only, so the new row does not conflict with the retracted one.
        let counts = write_sees_sql("edges");
        let insert = format!(
            "INSERT INTO edges (source_id, source_type, target_id, target_type,
                                relationship, properties)
             SELECT $1, $6, $2, $6, $3, $4
             WHERE NOT EXISTS (
                 SELECT 1 FROM edges
                 WHERE ((source_id = $1 AND target_id = $2)
                     OR (source_id = $2 AND target_id = $1))
                   AND relationship = ANY($5)
                   AND {EDGE_IN_FORCE_UNALIASED} AND {counts}
             )
             ON CONFLICT DO NOTHING
             RETURNING id"
        );
        let inserted: Option<Uuid> = sqlx::query_scalar(&insert)
            .bind(a)
            .bind(b)
            .bind(canonical_relationship(relationship))
            .bind(Json(properties))
            .bind(relationship_spellings(relationship))
            .bind(endpoint_type)
            .fetch_optional(&mut *conn)
            .await?;

        if let Some(id) = inserted {
            return Ok((id, true));
        }
        Self::symmetric_in_force_id(conn, a, b, relationship).await
    }

    /// The dedup-hit half of [`Self::create_symmetric_if_absent_returning_signed_conn`]:
    /// the id of the existing symmetric edge in force.
    async fn symmetric_in_force_id(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
    ) -> Result<(Uuid, bool), DbError> {
        // Dedup hit — surface the id of the existing symmetric edge in force.
        let counts = write_sees_sql("edges");
        let probe = format!(
            "-- VISIBILITY-EXEMPT: symmetric-dedup probe inside a WRITE path;
             -- same reasoning as `create_or_get`'s.
             SELECT id, candidate_state = 'candidate' FROM edges
             WHERE ((source_id = $1 AND target_id = $2)
                 OR (source_id = $2 AND target_id = $1))
               AND relationship = ANY($3)
               AND {EDGE_IN_FORCE_UNALIASED} AND {counts}
             ORDER BY (candidate_state <> 'committed')
             LIMIT 1"
        );
        let existing: Option<(Uuid, bool)> = sqlx::query_as(&probe)
            .bind(a)
            .bind(b)
            .bind(relationship_spellings(relationship))
            .fetch_optional(&mut *conn)
            .await?;
        match existing {
            Some((id, true)) => Err(DbError::waiting_candidate("link", id)),
            Some((id, false)) => Ok((id, false)),
            // `ON CONFLICT DO NOTHING` met a pair key whose row this session
            // does not read.
            None if is_alternative_of(relationship) => Err(DbError::Refused {
                kind: crate::RefusalKind::State,
                message: PAIR_LINK_REFUSAL.to_string(),
            }),
            None => Err(sqlx::Error::RowNotFound.into()),
        }
    }

    /// Symmetric idempotent create that reports the STORED row's orientation.
    ///
    /// Same bidirectional-dedup contract as
    /// [`Self::create_symmetric_if_absent_returning`], but the result also
    /// carries the `(source_id, target_id)` actually recorded on the surviving
    /// row rather than the `(a, b)` the caller passed. On a fresh insert those
    /// are the same; on a dedup hit against the REVERSE direction they are
    /// swapped.
    ///
    /// That distinction is load-bearing for belief-wiring callers. The matcher
    /// paths that use the plain `create_symmetric_if_absent` never wire belief
    /// (see `routes/cross_source.rs`'s "never `auto_wire_edge_if_epistemic`"
    /// note), so orientation is inert for them. `link_epistemic` DOES wire: it
    /// materializes a BBA keyed on `edge_id` from the source claim's interval
    /// onto the target. Handing it the caller's orientation on a reverse dedup
    /// hit would attach a factor that contradicts the row it is keyed to —
    /// "B contradicts A" on disk, "A's interval restricts B" in the BBA. With
    /// the stored orientation returned, the wire always matches the row.
    ///
    /// Runtime `sqlx::query*` throughout — no `.sqlx/` prepared-cache entry.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool, properties))]
    pub async fn create_symmetric_if_absent_oriented(
        pool: &PgPool,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<SymmetricEdgeUpsert, DbError> {
        let mut conn = pool.acquire().await?;
        Self::create_symmetric_if_absent_oriented_conn(&mut conn, a, b, relationship, properties)
            .await
    }

    /// [`Self::create_symmetric_if_absent_oriented`] on a connection the caller
    /// owns, so `link_epistemic` can write the edge on the same author-stamped
    /// transaction as the belief wiring keyed on its id. The pool-taking function
    /// above delegates here, so there is one INSERT and one dedup probe.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, properties))]
    pub async fn create_symmetric_if_absent_oriented_conn(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<SymmetricEdgeUpsert, DbError> {
        Self::create_symmetric_if_absent_oriented_signed_conn(
            conn,
            None,
            a,
            b,
            relationship,
            properties,
        )
        .await
    }

    /// [`Self::create_symmetric_if_absent_oriented_conn`], with the edge it
    /// INSERTS attested at INSERT by `key` (ruling R-50; see
    /// [`Self::create_signed_conn`]). A dedup hit writes nothing.
    ///
    /// # Errors
    /// As [`Self::create_symmetric_if_absent_oriented`], and
    /// `DbError::InvalidData` if the stored row cannot be attested.
    #[instrument(skip(conn, key, properties))]
    pub async fn create_symmetric_if_absent_oriented_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<SymmetricEdgeUpsert, DbError> {
        lock_symmetric_link(conn, a, b, relationship).await?;
        if let Some(key) = key {
            let att = new_attestation(a, "claim", b, "claim", relationship, properties, None);
            if let Some(row) =
                insert_attested_conn(conn, key, att, None, SymmetricGuard::InForce, false).await?
            {
                return Ok(SymmetricEdgeUpsert {
                    edge_id: row.id,
                    source_id: row.source_id,
                    target_id: row.target_id,
                    was_created: true,
                });
            }
            return Self::symmetric_in_force_oriented(conn, a, b, relationship).await;
        }
        crate::relation_types::check(relationship, "claim", "claim")?;
        // In force only (migration 120), as `create_symmetric_if_absent_returning_conn`:
        // a retracted link asserted again is a new edge (and the belief wiring
        // keyed on it attaches to a row in force), never a silent
        // `was_created = false` onto the retracted row. 090's
        // `edges_symmetric_relationship_uniq` covers matcher-sourced
        // `valid_to IS NULL` rows only, so the new row does not conflict.
        let counts = write_sees_sql("edges");
        let insert = format!(
            "INSERT INTO edges (source_id, source_type, target_id, target_type,
                                relationship, properties)
             SELECT $1, 'claim', $2, 'claim', $3, $4
             WHERE NOT EXISTS (
                 SELECT 1 FROM edges
                 WHERE ((source_id = $1 AND target_id = $2)
                     OR (source_id = $2 AND target_id = $1))
                   AND relationship = ANY($5)
                   AND {EDGE_IN_FORCE_UNALIASED} AND {counts}
             )
             RETURNING id, source_id, target_id"
        );
        let inserted: Option<(Uuid, Uuid, Uuid)> = sqlx::query_as(&insert)
            .bind(a)
            .bind(b)
            .bind(canonical_relationship(relationship))
            .bind(Json(properties))
            .bind(relationship_spellings(relationship))
            .fetch_optional(&mut *conn)
            .await?;

        if let Some((edge_id, source_id, target_id)) = inserted {
            return Ok(SymmetricEdgeUpsert {
                edge_id,
                source_id,
                target_id,
                was_created: true,
            });
        }
        Self::symmetric_in_force_oriented(conn, a, b, relationship).await
    }

    /// The dedup-hit half of
    /// [`Self::create_symmetric_if_absent_oriented_signed_conn`].
    async fn symmetric_in_force_oriented(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
    ) -> Result<SymmetricEdgeUpsert, DbError> {
        // Dedup hit — surface the existing row in force AS STORED, which may be
        // the reverse of the caller's (a, b).
        let counts = write_sees_sql("edges");
        let probe = format!(
            "SELECT id, source_id, target_id, candidate_state = 'candidate' FROM edges
             WHERE ((source_id = $1 AND target_id = $2)
                 OR (source_id = $2 AND target_id = $1))
               AND relationship = ANY($3)
               AND {EDGE_IN_FORCE_UNALIASED} AND {counts}
             ORDER BY (candidate_state <> 'committed')
             LIMIT 1"
        );
        let (edge_id, source_id, target_id, waiting): (Uuid, Uuid, Uuid, bool) =
            sqlx::query_as(&probe)
                .bind(a)
                .bind(b)
                .bind(relationship_spellings(relationship))
                .fetch_one(&mut *conn)
                .await?;
        if waiting {
            return Err(DbError::waiting_candidate("link", edge_id));
        }

        Ok(SymmetricEdgeUpsert {
            edge_id,
            source_id,
            target_id,
            was_created: false,
        })
    }

    /// Symmetric idempotent create for the HTTP route (`POST /api/v1/edges`),
    /// returning the full STORED [`EdgeRow`].
    ///
    /// Same bidirectional, in-force-only dedup as
    /// [`Self::create_symmetric_if_absent_oriented_conn`] — `(a, b)` and
    /// `(b, a)` with the same `relationship` are one edge — but shaped for the
    /// HTTP handler, which (unlike `link_epistemic`) accepts `valid_from` /
    /// `valid_to` and answers with every column of the row. On a dedup hit the
    /// returned row is the existing one AS STORED: its orientation may be the
    /// reverse of the caller's `(a, b)`, and its properties / validity window
    /// are the stored ones, not the request's. Belief-wiring callers must wire
    /// the returned `source_id` / `target_id` (see
    /// [`Self::create_symmetric_if_absent_oriented`] for why).
    ///
    /// Endpoint types are hard-coded `'claim'` / `'claim'` like the sibling
    /// functions: symmetry is only established between two claims.
    ///
    /// Two concurrent calls `(a, b)` / `(b, a)` store one row, like the
    /// siblings': the second waits for the first (`lock_link_fact`). An in-force
    /// reverse edge this connection cannot see (RLS) does not block the insert.
    ///
    /// Runtime `sqlx::query*` throughout — no `.sqlx/` prepared-cache entry.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails. On the
    /// dedup-hit branch that includes the case where the conflicting edge is not
    /// visible to this connection (`RowNotFound`): a loud error, never a wrong
    /// answer.
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip(conn, properties))]
    pub async fn create_symmetric_if_absent_row_conn(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        Self::create_symmetric_if_absent_row_signed_conn(
            conn,
            None,
            a,
            b,
            relationship,
            properties,
            valid_from,
            valid_to,
        )
        .await
    }

    /// [`Self::create_symmetric_if_absent_row_conn`], with the edge it INSERTS
    /// attested at INSERT by `key` (ruling R-50; see
    /// [`Self::create_signed_conn`]). A dedup hit writes nothing.
    ///
    /// # Errors
    /// As [`Self::create_symmetric_if_absent_row_conn`], and
    /// `DbError::InvalidData` if the stored row cannot be attested.
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip(conn, key, properties))]
    pub async fn create_symmetric_if_absent_row_signed_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        a: Uuid,
        b: Uuid,
        relationship: &str,
        properties: Option<serde_json::Value>,
        valid_from: Option<chrono::DateTime<chrono::Utc>>,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(EdgeRow, bool), DbError> {
        lock_symmetric_link(conn, a, b, relationship).await?;
        if let Some(key) = key {
            let att = new_attestation(
                a,
                "claim",
                b,
                "claim",
                relationship,
                properties.unwrap_or(serde_json::json!({})),
                valid_from,
            );
            if let Some(row) =
                insert_attested_conn(conn, key, att, valid_to, SymmetricGuard::InForce, false)
                    .await?
            {
                return Ok((row, true));
            }
            return Self::symmetric_in_force_row(conn, a, b, relationship).await;
        }
        crate::relation_types::check(relationship, "claim", "claim")?;

        // In force only (migration 120), as the other link-tool forms: a
        // retracted edge asserted again is a new edge.
        let counts = write_sees_sql("edges");
        let insert = format!(
            "INSERT INTO edges (source_id, source_type, target_id, target_type,
                                relationship, properties, valid_from, valid_to)
             SELECT $1, 'claim', $2, 'claim', $3, $4, $5, $6
             WHERE NOT EXISTS (
                 SELECT 1 FROM edges
                 WHERE ((source_id = $1 AND target_id = $2)
                     OR (source_id = $2 AND target_id = $1))
                   AND relationship = ANY($7)
                   AND {EDGE_IN_FORCE_UNALIASED} AND {counts}
             )
             RETURNING id, source_id, source_type, target_id, target_type,
                       relationship, properties, valid_from, valid_to"
        );
        let inserted: Option<SymmetricRow> = sqlx::query_as(&insert)
            .bind(a)
            .bind(b)
            .bind(canonical_relationship(relationship))
            .bind(Json(properties.unwrap_or(serde_json::json!({}))))
            .bind(valid_from)
            .bind(valid_to)
            .bind(relationship_spellings(relationship))
            .fetch_optional(&mut *conn)
            .await?;

        if let Some(row) = inserted {
            return Ok((symmetric_edge_row(row), true));
        }
        Self::symmetric_in_force_row(conn, a, b, relationship).await
    }

    /// The dedup-hit half of
    /// [`Self::create_symmetric_if_absent_row_signed_conn`]: the existing row
    /// in force AS STORED, which may be the reverse of the caller's (a, b).
    async fn symmetric_in_force_row(
        conn: &mut sqlx::PgConnection,
        a: Uuid,
        b: Uuid,
        relationship: &str,
    ) -> Result<(EdgeRow, bool), DbError> {
        Self::refuse_waiting_link(conn, a, b, relationship, true).await?;
        let counts = write_sees_sql("edges");
        let probe = format!(
            "-- VISIBILITY-EXEMPT: symmetric-dedup probe inside a WRITE path;
             -- same reasoning as `create_or_get`'s.
             SELECT id, source_id, source_type, target_id, target_type,
                    relationship, properties, valid_from, valid_to
               FROM edges
              WHERE ((source_id = $1 AND target_id = $2)
                  OR (source_id = $2 AND target_id = $1))
                AND relationship = ANY($3)
                AND {EDGE_IN_FORCE_UNALIASED} AND {counts}
              ORDER BY (candidate_state <> 'committed')
              LIMIT 1"
        );
        let existing: SymmetricRow = sqlx::query_as(&probe)
            .bind(a)
            .bind(b)
            .bind(relationship_spellings(relationship))
            .fetch_one(&mut *conn)
            .await?;

        Ok((symmetric_edge_row(existing), false))
    }

    /// Get edges by source entity
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn get_by_source<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        source_id: Uuid,
        source_type: &str,
    ) -> Result<Vec<EdgeRow>, DbError> {
        // MACRO SITE — static bypass-bool spelling; `sqlx::query!` cannot be
        // spliced. This is the STATIC TRANSCRIPTION of
        // `Viewer::edge_predicate_fragment` (PR-13): the co-ownership
        // INTERSECTION, not the plain predicate. Same arity and the SAME two
        // binds as before — `co_owner_group_id` (migration 072) reads the group
        // array a second time. A cross-group edge is visible only to a
        // principal in BOTH groups; `co_owner_group_id IS NULL` is the
        // single-owner case and short-circuits.
        let rows = sqlx::query!(
            r#"
            SELECT id, source_id, source_type, target_id, target_type, relationship, properties, valid_from, valid_to
            FROM edges
            WHERE source_id = $1 AND source_type = $2
              AND ($3::bool OR visibility = 'public'
                   OR (owner_group_id = ANY($4::uuid[])
                       AND (co_owner_group_id IS NULL
                            OR co_owner_group_id = ANY($4::uuid[]))))
            ORDER BY created_at DESC
            "#,
            source_id,
            source_type,
            viewer.bypass_bind(),
            viewer.group_bind().unwrap_or(&[]),
        )
        .fetch_all(executor)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| EdgeRow {
                id: row.id,
                source_id: row.source_id,
                source_type: row.source_type,
                target_id: row.target_id,
                target_type: row.target_type,
                relationship: row.relationship,
                properties: row.properties,
                valid_from: row.valid_from,
                valid_to: row.valid_to,
            })
            .collect())
    }

    /// At most `limit` of the edges `of` names that this viewer can see, with
    /// both of their ends, newest first. The bounded form of [`Self::get_by_source`] /
    /// [`Self::get_by_target`], for a read whose node may be a hub: the filters
    /// and the cut run in SQL, so no more than `limit` rows leave the database
    /// whatever the node's degree. Ask for one more than is served to learn
    /// whether there were more.
    ///
    /// `in_force_at` leaves out edges retired at that instant
    /// ([`EdgeRow::retired_at`], in SQL); pass [`Self::db_now`]. `None` returns
    /// them too.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, viewer))]
    pub async fn incident_page(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        of: &IncidentEdges<'_>,
        in_force_at: Option<chrono::DateTime<chrono::Utc>>,
        limit: i64,
    ) -> Result<Vec<EdgeRow>, DbError> {
        let spellings = of.relationship.map(relationship_spellings);
        let args = || {
            let mut args = PgArguments::default();
            args.add(of.node_id)?;
            args.add(of.node_type)?;
            args.add(&spellings)?;
            args.add(in_force_at)?;
            Ok(args)
        };
        let filter = format!(
            "{} AND ($4::timestamptz IS NULL OR e.valid_to IS NULL OR e.valid_to > $4)",
            of.filter_sql()
        );
        readable_page(
            conn,
            viewer,
            &filter,
            "e.created_at DESC, e.id",
            args,
            limit,
        )
        .await
    }

    /// How many of the edges `of` names that this viewer can see, with both of
    /// their ends, are retired at `now`: what [`Self::incident_page`] leaves out with
    /// `in_force_at: Some(now)`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn count_retired_incident<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        of: &IncidentEdges<'_>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<i64, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT count(*) FROM edges e \
                 WHERE {} AND e.valid_to <= $4 /* {{EDGE_VISIBILITY:e}} */{}",
                of.filter_sql(),
                of.ends_readable(viewer)
            ),
            5,
        );
        let mut q = sqlx::query_scalar::<_, i64>(&sql)
            .bind(of.node_id)
            .bind(of.node_type)
            .bind(of.relationship.map(relationship_spellings))
            .bind(now);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// The entity types node `node_id` carries as an edge endpoint, from the
    /// edges this viewer can see: every distinct `source_type` of an edge
    /// leaving it and `target_type` of an edge entering it, sorted.
    ///
    /// Backlog cdd8d097 / aedde855 (G9). [`Self::get_by_source`] and
    /// [`Self::get_by_target`] key on `(id, type)`, and the graph tools passed
    /// the literal `"claim"`, so a paper, workflow or agent node returned no
    /// edges at all. The edges table is the one place every endpoint type is
    /// recorded, whatever table backs it (`entity_types` is operator-extensible),
    /// so the node's real type is read from there rather than probed table by
    /// table. Normally one type; more than one only if two tables share a UUID,
    /// and then the caller reads each.
    ///
    /// Filtered by the co-owner-aware edge predicate and by both ends, so it
    /// reveals a type only through an edge the viewer could already read.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn endpoint_types<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        node_id: Uuid,
    ) -> Result<Vec<String>, DbError> {
        // A viewer that no read narrows is not asked about the ends.
        let end = |id: &str, ty: &str| match viewer.group_bind() {
            Some(_) => end_readable(id, ty),
            None => "true".to_string(),
        };
        // The node's own end is asked once per type, and the other end until one
        // edge of that type passes: a hub's edges are not all checked.
        let side = |near: &str, far: &str| {
            format!(
                "SELECT types.t FROM ( \
                     SELECT DISTINCT e.{near}_type AS t FROM edges e \
                     WHERE e.{near}_id = $1 /* {{EDGE_VISIBILITY:e}} */ \
                 ) types \
                 WHERE (SELECT true FROM edges e \
                         WHERE e.{near}_id = $1 AND e.{near}_type = types.t \
                           /* {{EDGE_VISIBILITY:e}} */ AND {} \
                         LIMIT 1)",
                end(&format!("e.{far}_id"), &format!("e.{far}_type"))
            )
        };
        let sql = viewer.splice(
            &format!(
                "SELECT t FROM ({} UNION {}) node WHERE {} ORDER BY t",
                side("source", "target"),
                side("target", "source"),
                end("$1", "node.t")
            ),
            2,
        );
        let mut q = sqlx::query_scalar::<_, String>(&sql).bind(node_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// List the claim→claim edges leaving `source_id` that can carry an
    /// edge-factor BBA on their target, restricted to targets that are still
    /// `is_current`.
    ///
    /// Returns `(edge_id, target_id, relationship)` per edge.
    ///
    /// # Why this exists (and why the obvious query is wrong)
    /// `ClaimRepository::supersede` re-points every non-`supersedes` outgoing
    /// edge onto the **replacement** claim *inside* its transaction (grep:
    /// `Migrate outgoing edges: redirect edges FROM old claim`). A cascade
    /// that enumerates `source_id = <retracted claim>` after the commit
    /// therefore matches nothing at all — the only edge still touching the old
    /// uuid is the `supersedes` edge, whose *source* is the new claim. Callers
    /// must pass the **new** claim id here.
    ///
    /// Currency has two independent parts and BOTH are enforced here:
    /// - the TARGET claim's currency, joined from `claims.is_current`;
    /// - the EDGE's own currency, via [`EDGE_IN_FORCE`] over `valid_to`.
    ///
    /// A previous version of this comment claimed `edges` "carries no per-row
    /// currency flag ... so any query that filters on one fails at runtime",
    /// while simultaneously listing `valid_to` among the columns. That was
    /// self-contradictory: the intended point was that edges have no
    /// `is_current` column, but as written it discouraged filtering on the
    /// bitemporal column that does exist. Corrected, because this function is
    /// the retraction cascade's edge selector and is exactly where a retracted
    /// edge must stop contributing.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn list_current_claim_targets<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        source_id: Uuid,
    ) -> Result<Vec<(Uuid, Uuid, String)>, DbError> {
        // Both filters are required and neither subsumes the other:
        // `EDGE_IN_FORCE` drops retracted edges (this function is the retraction
        // cascade's edge selector), and the VISIBILITY markers drop rows the
        // viewer cannot see. Losing either one is a silent correctness bug in
        // opposite directions — a retracted edge still cascading, or a private
        // claim leaking into a cascade.
        //
        // The markers are escaped `{{EDGE_VISIBILITY:e}}` because this string now
        // goes through `format!` first (to interpolate `EDGE_IN_FORCE`); an
        // unescaped `{EDGE_VISIBILITY:e}` would be parsed as a format argument and
        // fail to compile. `splice` then substitutes the real predicate and
        // asserts the marker was present, so a future edit that drops it fails
        // loudly rather than failing open.
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT e.id, e.target_id, e.relationship
            FROM edges e
            JOIN claims c ON c.id = e.target_id AND c.is_current = true
            WHERE e.source_id = $1
              AND e.source_type = 'claim'
              AND e.target_type = 'claim'
              AND e.relationship <> 'supersedes'
              AND {EDGE_IN_FORCE}
              /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:c}} */
            ORDER BY e.id
            "#
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, String)>(&sql).bind(source_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<(Uuid, Uuid, String)> = q.fetch_all(executor).await?;

        Ok(rows)
    }

    /// The claims the in-force edges sourced at `sources` point at, each with
    /// the edge's relationship and whether the claim's cached belief changed at
    /// or after `since` (`claims.belief_folded_at`, migration 415). Edges
    /// without a BBA are included.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, sources))]
    pub async fn targets_with_refold_since<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        sources: &[Uuid],
        since: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<(Uuid, String, bool)>, DbError> {
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT DISTINCT e.target_id, e.relationship,
                   COALESCE(t.belief_folded_at >= $2, false)
            FROM edges e
            JOIN claims t ON t.id = e.target_id
            WHERE e.source_id = ANY($1)
              AND e.source_type = 'claim'
              AND e.target_type = 'claim'
              AND e.relationship <> 'supersedes'
              AND {EDGE_IN_FORCE}
              /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:t}} */
            ORDER BY 1, 2
            "#
            ),
            3,
        );
        let mut q = sqlx::query_as::<_, (Uuid, String, bool)>(&sql)
            .bind(sources)
            .bind(since);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The live (not retracted) BBAs that the in-force edges sourced at
    /// `sources` give other claims, holders retired or not: what holds a value
    /// derived from those claims. Ordered by holder, edge and row.
    ///
    /// Read through `viewer`: a BBA on an edge or a holder it cannot read is
    /// absent, and nothing says so.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, sources))]
    pub async fn live_edge_bbas_sourced_by<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        sources: &[Uuid],
    ) -> Result<Vec<SourcedEdgeBba>, DbError> {
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT mf.id AS mass_function_id, mf.claim_id AS holder_id, e.id AS edge_id,
                   e.source_id, e.target_id, e.relationship,
                   COALESCE(s.is_current, true) AS source_current
            FROM edges e
            JOIN mass_functions mf
              ON mf.slot_kind = 'edge' AND mf.slot_id = e.id AND mf.retracted_at IS NULL
            JOIN claims s ON s.id = e.source_id
            JOIN claims h ON h.id = mf.claim_id
            WHERE e.source_id = ANY($1)
              AND e.source_type = 'claim'
              AND e.target_type = 'claim'
              AND e.relationship <> 'supersedes'
              AND {EDGE_IN_FORCE}
              /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:mf}} */
              /* {{VISIBILITY:s}} */ /* {{VISIBILITY:h}} */
            ORDER BY mf.claim_id, e.id, mf.id
            "#
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, SourcedEdgeBba>(&sql).bind(sources);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// `agent`'s write-path classifications since `since`, counted from the
    /// edges its `submit_claim` and `memorize` submissions wrote (backlog
    /// c9e81bb0). Every submission writes exactly one such edge: `AUTHORED`
    /// when it inserted the claim, `CORROBORATED` when it re-asserted one (a
    /// novelty-gate corroboration or a content-hash dedup; ownership spec
    /// P4), each with `{tool, was_created}`, plus `corroboration: true` for a
    /// novelty-gate corroboration, `novelty_band` and `nearest_distance`
    /// (`epigraph_mcp::tools::novelty_gate::GateTelemetry`). Edges written
    /// before P4 record every submission as `AUTHORED` with the same
    /// properties, and are classified by them in the same way. So the counts
    /// need no table of their own.
    ///
    /// A false create is a gated insertion whose nearest claim was at a cosine
    /// distance in `[false_create_min, false_create_max)`. The writer measures
    /// that distance to the nearest claim the edge's own readers can read, so
    /// the stored value tells them nothing about a claim outside their view.
    ///
    /// Filtered by the edge predicate AND the authored claim's predicate: a
    /// submission is counted only when the viewer can read both.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn authored_write_telemetry<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        agent: Uuid,
        since: chrono::DateTime<chrono::Utc>,
        false_create_min: f64,
        false_create_max: f64,
    ) -> Result<AuthoredWriteTelemetry, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT
              count(*) AS submissions,
              count(*) FILTER (WHERE w.created) AS insertions,
              count(*) FILTER (WHERE w.corroboration) AS corroborated,
              count(*) FILTER (WHERE NOT w.created AND NOT w.corroboration)
                AS content_hash_dedups,
              count(*) FILTER (WHERE w.band IS NOT NULL) AS with_band,
              count(*) FILTER (WHERE w.band = 'fresh') AS fresh,
              count(*) FILTER (WHERE w.band = 'near_duplicate') AS near_duplicate,
              count(*) FILTER (WHERE w.band = 'duplicate_inserted') AS duplicate_inserted,
              count(*) FILTER (WHERE w.band = 'exact_resubmit') AS exact_resubmit,
              count(*) FILTER (WHERE w.band = 'skipped') AS skipped,
              count(*) FILTER (WHERE w.gated) AS gated_insertions,
              count(*) FILTER (WHERE w.gated AND w.distance >= $3 AND w.distance < $4)
                AS false_creates,
              count(*) FILTER (WHERE w.created AND 'near-duplicate' = ANY(w.labels))
                AS near_duplicate_labelled
            FROM (
              SELECT
                coalesce(e.properties->>'was_created' = 'true', false) AS created,
                coalesce(e.properties->>'corroboration' = 'true', false) AS corroboration,
                e.properties->>'novelty_band' AS band,
                coalesce(e.properties->>'was_created' = 'true', false)
                  AND coalesce(e.properties->>'novelty_band'
                        IN ('fresh', 'near_duplicate', 'duplicate_inserted'), false)
                  AS gated,
                CASE WHEN jsonb_typeof(e.properties->'nearest_distance') = 'number'
                     THEN (e.properties->>'nearest_distance')::float8 END AS distance,
                c.labels
              FROM edges e
              JOIN claims c ON c.id = e.target_id
              WHERE e.source_id = $1
                AND e.source_type = 'agent'
                AND e.target_type = 'claim'
                AND e.relationship IN ('AUTHORED', 'CORROBORATED')
                AND e.properties->>'tool' IN ('submit_claim', 'memorize')
                AND e.created_at >= $2
                /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:c} */
            ) w
            "#,
            5,
        );
        let mut q = sqlx::query_as::<_, AuthoredWriteTelemetry>(&sql)
            .bind(agent)
            .bind(since)
            .bind(false_create_min)
            .bind(false_create_max);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// The claims that depend on `claim_id` through an in-force edge `viewer`
    /// can read (backlog 80ab341f): every current claim `claim_id` `supports`,
    /// and every current claim it `corroborates` or that corroborates it.
    /// Relationships match in any ASCII case.
    ///
    /// `corroborates` is symmetric (`SYMMETRIC_CLAIM_RELATIONSHIPS`): its
    /// writers keep one row per unordered pair, stored in whichever order the
    /// first writer named, so it is read in both directions. `supports` is
    /// directional, and only the claims it points AT depend on the source.
    ///
    /// Read BEFORE a supersession moves these edges onto the replacement, so
    /// a caller can be told every dependent whether or not the cascade runs
    /// or finds a derived record (a BBA or a cache) to repair on it.
    ///
    /// Filtered by the edge predicate AND the dependent claim's predicate, as
    /// [`Self::list_current_claim_targets`] is: an edge stamped wider than its
    /// far endpoint must not name a claim the viewer cannot read. Ordered by
    /// `(claim_id, edge_id)`.
    ///
    /// Each row carries the dependent's role
    /// ([`crate::repos::claim_role::claim_role_sql`]) beside its cached belief
    /// columns, because the role says how to read that cache: a compound's
    /// cached belief is the fold of its own BBAs.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn claim_dependents<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<Vec<ClaimDependentRow>, DbError> {
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT d.dependent AS claim_id, e.id AS edge_id,
                   lower(e.relationship) AS relationship,
                   {role} AS role,
                   c.truth_value, c.belief, c.plausibility, c.pignistic_prob
            FROM edges e
            CROSS JOIN LATERAL (
                SELECT CASE WHEN e.source_id = $1 THEN e.target_id ELSE e.source_id END
                       AS dependent
            ) d
            JOIN claims c ON c.id = d.dependent AND c.is_current = true
            WHERE e.source_type = 'claim'
              AND e.target_type = 'claim'
              AND (
                    (e.source_id = $1 AND lower(e.relationship) IN ('supports', 'corroborates'))
                 OR (e.target_id = $1 AND lower(e.relationship) = 'corroborates')
              )
              AND d.dependent <> $1
              AND {EDGE_IN_FORCE}
              /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:c}} */
            ORDER BY d.dependent, e.id
            "#,
                role = crate::repos::claim_role::claim_role_sql("c"),
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, ClaimDependentRow>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// How many links that contradict or refute `claim_id` the viewer can read:
    /// in-force, accepted `contradicts` and `refutes` links from a current
    /// claim, and, since `contradicts` is symmetric, those stored the other way
    /// round. A supersession leaves them on the claim it retires, so its caller
    /// is told how many no longer count.
    ///
    /// Filtered by the edge predicate and the other claim's, as
    /// [`Self::claim_dependents`] is.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn count_contradictions<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<i64, DbError> {
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT COUNT(*)
            FROM edges e
            JOIN claims c
              ON c.id = CASE WHEN e.target_id = $1 THEN e.source_id ELSE e.target_id END
             AND c.is_current = true AND c.id <> $1
            WHERE e.source_type = 'claim'
              AND e.target_type = 'claim'
              AND (
                    (e.target_id = $1 AND lower(e.relationship) IN ('contradicts', 'refutes'))
                 OR (e.source_id = $1 AND lower(e.relationship) = 'contradicts')
              )
              AND e.candidate_state = 'committed'
              AND {EDGE_IN_FORCE}
              /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:c}} */
            "#
            ),
            2,
        );
        let mut q = sqlx::query_scalar(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// One step of a selection walk (backlog 02d9e9a1,
    /// `epigraph_engine::visibility_act::plan_selection`): every in-force
    /// claim-to-claim edge `viewer` can read with a relationship in
    /// `relationships` (each matched in every stored spelling,
    /// [`relationship_spellings`]) that leaves (`outgoing`) or enters
    /// (`incoming`) a claim of `frontier`, as `(from, to, relationship,
    /// to_is_current)`: `from` the frontier claim, `to` the claim across the
    /// edge. Only a `to` claim the viewer can read is returned, so a claim the
    /// caller cannot read is never named, and an edge that is retracted
    /// (`valid_to` passed) is not followed. Ordered by `(from, to,
    /// relationship)`, at most `limit` rows.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, frontier))]
    #[allow(clippy::too_many_arguments)]
    pub async fn claim_neighbors_for_selection<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        frontier: &[Uuid],
        relationships: &[&str],
        outgoing: bool,
        incoming: bool,
        limit: i64,
    ) -> Result<Vec<(Uuid, Uuid, String, bool)>, DbError> {
        let spellings: Vec<String> = relationships
            .iter()
            .flat_map(|r| relationship_spellings(r))
            .collect();
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT s.from_id, s.to_id, s.relationship, c.is_current
              FROM (
                SELECT f.id AS from_id, e.target_id AS to_id, e.relationship, e.id AS edge_id
                  FROM unnest($1::uuid[]) AS f(id)
                  JOIN edges e ON e.source_id = f.id
                 WHERE $3::bool
                   AND e.source_type = 'claim' AND e.target_type = 'claim'
                   AND e.relationship = ANY($2::text[])
                   AND {EDGE_IN_FORCE}
                   /* {{EDGE_VISIBILITY:e}} */
                UNION ALL
                SELECT f.id AS from_id, e.source_id AS to_id, e.relationship, e.id AS edge_id
                  FROM unnest($1::uuid[]) AS f(id)
                  JOIN edges e ON e.target_id = f.id
                 WHERE $4::bool
                   AND e.source_type = 'claim' AND e.target_type = 'claim'
                   AND e.relationship = ANY($2::text[])
                   AND {EDGE_IN_FORCE}
                   /* {{EDGE_VISIBILITY:e}} */
              ) AS s
              JOIN claims c ON c.id = s.to_id
             WHERE true /* {{VISIBILITY:c}} */
             ORDER BY s.from_id, s.to_id, s.relationship, s.edge_id
             LIMIT $5
            "#
            ),
            6,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, String, bool)>(&sql)
            .bind(frontier)
            .bind(&spellings)
            .bind(outgoing)
            .bind(incoming)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Every edge `viewer` can read, both of its ends included, with a claim of
    /// `claim_ids` or a workflow of `workflow_ids` as an endpoint, with its
    /// stored tenancy, ordered by id, at most `limit` rows. A widening act's
    /// dry run reads it before and after a trial of the act it rolls back
    /// (`epigraph_engine::visibility_act`, backlog 02d9e9a1), to report which
    /// edges the act widens and which it leaves.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, claim_ids, workflow_ids))]
    pub async fn tenancy_incident_to<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_ids: &[Uuid],
        workflow_ids: &[Uuid],
        limit: i64,
    ) -> Result<Vec<IncidentEdgeTenancy>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                        e.relationship, e.visibility::text AS visibility, e.owner_group_id, \
                        e.co_owner_group_id \
                   FROM edges e \
                  WHERE ((e.source_type = 'claim' AND e.source_id = ANY($1::uuid[])) \
                      OR (e.target_type = 'claim' AND e.target_id = ANY($1::uuid[])) \
                      OR (e.source_type = 'workflow' AND e.source_id = ANY($2::uuid[])) \
                      OR (e.target_type = 'workflow' AND e.target_id = ANY($2::uuid[]))) \
                    /* {{EDGE_VISIBILITY:e}} */{ends} \
                  ORDER BY e.id \
                  LIMIT $3",
                ends = ends_readable(viewer)
            ),
            4,
        );
        let mut q = sqlx::query_as::<_, IncidentEdgeTenancy>(&sql)
            .bind(claim_ids)
            .bind(workflow_ids)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Can `viewer` READ the edge `id`? The edge-visibility predicate (the
    /// owner / co-owner intersection, `Viewer::edge_predicate_fragment`),
    /// spliced, and both of the edge's ends: an edge onto a node the viewer
    /// cannot read is not readable, whatever tenancy the edge row carries.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    pub async fn visible_to(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<bool, DbError> {
        Ok(Self::get_visible(conn, viewer, id).await?.is_some())
    }

    /// May `viewer` name the edge `id` in a change? Yes when it can read the
    /// edge ([`Self::visible_to`]). Yes also when the edge itself is readable
    /// and `viewer` writes for its owner or co-owner: an owner ends or relabels
    /// its own edge also after an end is gone or no longer readable to it, and
    /// both cases answer alike.
    ///
    /// The caller gate for MCP `patch_edge` / `delete_edge`. Their writes run
    /// under the write identity's stamp, so this asks the CALLER's viewer, for
    /// ownership too: an edge only the server's agent could write stays "not
    /// found" to a caller who cannot read it (batch H-a review,
    /// atomicity-authz). Run it on the same transaction as the write.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, viewer))]
    pub async fn may_be_changed_by(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            "SELECT EXISTS (SELECT 1 FROM edges e \
                            WHERE e.id = $1 /* {EDGE_VISIBILITY:e} */ \
                              AND (e.owner_group_id = ANY ($2::uuid[]) \
                                   OR e.co_owner_group_id = ANY ($2::uuid[])))",
            3,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql)
            .bind(id)
            .bind(viewer.writable_groups());
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(&mut *conn).await? || Self::visible_to(conn, viewer, id).await?)
    }

    /// The edge `id` as `viewer` reads it, retired or in force; `None` when no
    /// edge has this id and when the viewer cannot read the one that does, or
    /// one of its ends.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, viewer))]
    pub async fn get_visible(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<EdgeRow>, DbError> {
        let sql = viewer.splice(
            &format!("SELECT {EDGE_ROW} FROM edges e WHERE e.id = $1 /* {{EDGE_VISIBILITY:e}} */"),
            2,
        );
        let mut q = sqlx::query_as::<_, EdgeRow>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let row = q.fetch_all(&mut *conn).await?;
        Ok(with_readable_ends(conn, viewer, row).await?.pop())
    }

    /// The source and target type of the edge `id`, for a caller who asks to
    /// change it: when `viewer` reads the edge row and writes for its owner or
    /// co-owner, whether or not it reads the two ends, and otherwise when it
    /// reads the edge ([`Self::get_visible`]). `None` when neither holds, an
    /// unknown id included: the types are then not known, and a check that
    /// depends on them must refuse. Run it on the transaction of the write.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if a database query fails.
    #[instrument(skip(conn, viewer))]
    pub async fn end_types_for_change(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<(String, String)>, DbError> {
        let sql = viewer.splice(
            "SELECT e.source_type::text, e.target_type::text FROM edges e \
              WHERE e.id = $1 /* {EDGE_VISIBILITY:e} */ \
                AND (e.owner_group_id = ANY ($2::uuid[]) \
                     OR e.co_owner_group_id = ANY ($2::uuid[]))",
            3,
        );
        let mut q = sqlx::query_as::<_, (String, String)>(&sql)
            .bind(id)
            .bind(viewer.writable_groups());
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        if let Some(own) = q.fetch_optional(&mut *conn).await? {
            return Ok(Some(own));
        }
        Ok(Self::get_visible(&mut *conn, viewer, id)
            .await?
            .map(|e| (e.source_type, e.target_type)))
    }

    /// The in-force claim-to-claim edges `viewer` can read, as
    /// `(source_id, target_id, relationship, properties)`: the edge set
    /// `POST /api/v1/reasoning/analyze` reasons over when its caller supplies
    /// none.
    ///
    /// With `among = Some(ids)` only edges whose source AND target are both in
    /// `ids` are returned. With `None`, every such edge.
    /// `limit = None` is `LIMIT NULL`, i.e. no cap.
    ///
    /// Filtered by the co-owner-aware edge predicate
    /// (`Viewer::edge_predicate_fragment`) AND by the claim predicate on both
    /// endpoints, so a derived result can name only claims the viewer can
    /// read. The edge predicate alone is not enough: it trusts the edge's own
    /// stamp, and an edge stamped wider than one of its endpoints (a legacy
    /// row, a stamp forced past migration 070's trigger) would otherwise carry
    /// a hidden claim's id into the analysis (backlog 2e44a404).
    ///
    /// Committed links between committed claims only (migration 417).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, among))]
    pub async fn claim_edges_for_reasoning<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        among: Option<&[Uuid]>,
        limit: Option<i64>,
    ) -> Result<Vec<(Uuid, Uuid, String, serde_json::Value)>, DbError> {
        // Two statements, not one `$1::uuid[] IS NULL OR ...` disjunction: a
        // cached prepared statement can settle on a generic plan, which cannot
        // use an index through that disjunction, and the id-scoped arm would
        // then scan every edge. Each statement carries its own predicate.
        let sql = match among {
            Some(_) => viewer.splice(
                "SELECT e.source_id, e.target_id, e.relationship, e.properties \
                   FROM edges e \
                   JOIN claims cs ON cs.id = e.source_id \
                   JOIN claims ct ON ct.id = e.target_id \
                  WHERE e.source_type = 'claim' \
                    AND e.target_type = 'claim' \
                    AND e.candidate_state = 'committed' \
                    AND cs.candidate_state = 'committed' AND ct.candidate_state = 'committed' \
                    AND e.source_id = ANY($1) \
                    AND e.target_id = ANY($1) \
                    AND (e.valid_to IS NULL OR e.valid_to > now()) \
                    /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:cs} */ /* {VISIBILITY:ct} */ \
                  LIMIT $2",
                3,
            ),
            None => viewer.splice(
                "SELECT e.source_id, e.target_id, e.relationship, e.properties \
                   FROM edges e \
                   JOIN claims cs ON cs.id = e.source_id \
                   JOIN claims ct ON ct.id = e.target_id \
                  WHERE e.source_type = 'claim' \
                    AND e.target_type = 'claim' \
                    AND (e.valid_to IS NULL OR e.valid_to > now()) \
                    AND e.candidate_state = 'committed' \
                    AND cs.candidate_state = 'committed' AND ct.candidate_state = 'committed' \
                    /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:cs} */ /* {VISIBILITY:ct} */ \
                  LIMIT $1",
                2,
            ),
        };
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, String, Json<serde_json::Value>)>(&sql);
        if let Some(ids) = among {
            q = q.bind(ids);
        }
        q = q.bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor)
            .await?
            .into_iter()
            .map(|(s, t, r, Json(p))| (s, t, r, p))
            .collect())
    }

    /// The edge-keyed BBA cleanup every application act that withdraws an edge
    /// runs, in the act's own transaction (migration 120; D1 names edge-keyed
    /// BBA deletes an administrative cascade).
    ///
    /// When a BBA is keyed on the edge's slot (`mass_functions.slot_kind =
    /// 'edge'`, `slot_id` = the edge, migration 267; any writer's, asked of
    /// 267's `epigraph_edge_bbas_keyed`, which answers only the edge's writer)
    /// and the act withdrew it (see [`EdgeWithdrawal`]):
    ///
    /// * (b) it FIRST records a `cause = 'edge_retract'` deferral through
    ///   120's `epigraph_record_cascade_deferral` (the session must own or
    ///   co-own the edge, and the edge must be out of force; the row names the
    ///   session principal). The DEFINER derives the deferral's `sources` from
    ///   state, as the claims of the session's own BBA rows keyed on the edge,
    ///   so it runs before (a) deletes them; no caller names a claim to
    ///   re-derive. The caller cannot re-derive a belief cache it does not own,
    ///   so the administrative replay re-derives those claims, together with
    ///   the claims of every OTHER writer's BBA keyed on the edge, which it
    ///   removes. Recorded even when only the caller's own BBAs existed, so
    ///   their claims are re-derived.
    /// * (a) it then deletes the caller's OWN live edge-keyed BBAs, scoped
    ///   explicitly to the session's writable set (the same set the definer
    ///   read), so a privileged stamped session is held to the same owner
    ///   scope as the application role. A retracted one is kept for audit.
    ///
    /// [`EdgeWithdrawal::BeingDeleted`] first closes the row's window
    /// (`valid_to = now()`, the transaction's start, so `valid_to <= now()`
    /// holds for the rest of the act): the deferral definer admits only an edge
    /// out of force, and the row is deleted by the caller right after.
    ///
    /// A future-dated retraction, or an edge no BBA can be keyed on, does
    /// nothing.
    ///
    /// # Errors
    /// The deferral definer's refusal or any query error; the caller's act
    /// rolls back with it.
    #[instrument(skip(conn, oauth))]
    pub async fn withdraw_edge_bbas_conn(
        conn: &mut sqlx::PgConnection,
        edge_id: Uuid,
        withdrawal: EdgeWithdrawal,
        oauth: Option<&serde_json::Value>,
        reason: &str,
    ) -> Result<BbaCleanup, DbError> {
        // Reads only whether a BBA is keyed on the edge the caller's act
        // touches (through 267's definer: the rows are other writers' too, and
        // readable only under their claims' tenancy), the edge's own
        // `valid_to`, and whether the session owns it. An edge the session does not own is left alone: the
        // act itself is refused by row security (and rolls back), and the
        // deferral definer would refuse it anyway.
        let (keyed, withdrawn, owned): (bool, bool, bool) = sqlx::query_as(
            "-- VISIBILITY-EXEMPT: the state of an edge the caller's act touches.\n\
             SELECT public.epigraph_edge_bbas_keyed($1), \
                    COALESCE((SELECT CASE WHEN $2 THEN true \
                                          ELSE e.valid_to IS NOT NULL AND e.valid_to <= now() END \
                                FROM edges e WHERE e.id = $1), false), \
                    COALESCE((SELECT public.epigraph_bypass() \
                                     OR e.owner_group_id = ANY (public.epigraph_writable_groups()) \
                                     OR e.co_owner_group_id \
                                        = ANY (public.epigraph_writable_groups()) \
                                FROM edges e WHERE e.id = $1), false)",
        )
        .bind(edge_id)
        .bind(withdrawal == EdgeWithdrawal::BeingDeleted)
        .fetch_one(&mut *conn)
        .await?;
        if !keyed || !withdrawn || !owned {
            return Ok(BbaCleanup::default());
        }
        if withdrawal == EdgeWithdrawal::BeingDeleted {
            // The row is deleted right after this returns; close its window
            // first so the deferral definer sees an edge out of force (it
            // admits no edge in force, so no deferral names a live edge).
            sqlx::query(
                "UPDATE edges SET valid_to = now() \
                  WHERE id = $1 AND (valid_to IS NULL OR valid_to > now())",
            )
            .bind(edge_id)
            .execute(&mut *conn)
            .await?;
        }
        // (b) The deferral, BEFORE (a): the definer reads the caller's own
        // rows keyed on the edge as the claims to re-derive (the caller names
        // none), and hands every other writer's rows to the replay.
        let principal: Option<Uuid> = sqlx::query_scalar("SELECT public.epigraph_principal_id()")
            .fetch_one(&mut *conn)
            .await?;
        let deferral = crate::repos::admin_cascade::record_deferral(
            &mut *conn,
            "edge_retract",
            principal,
            edge_id,
            None,
            &[],
            oauth,
            reason,
        )
        .await?;
        // (a) The caller's own LIVE rows. A retracted one (migration 184) is
        // kept for audit and stays keyed on the withdrawn edge, where nothing
        // folds it (rulings R-79, R-103).
        let deleted = sqlx::query(
            "DELETE FROM mass_functions \
              WHERE slot_kind = 'edge' AND slot_id = $1 \
                AND owner_group_id = ANY (public.epigraph_writable_groups()) \
                AND retracted_at IS NULL",
        )
        .bind(edge_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        Ok(BbaCleanup {
            deleted,
            deferral_event_id: Some(deferral),
        })
    }

    /// The administrative half of an `edge_retract` cascade, on the
    /// MAINTENANCE connection: remove every LIVE BBA keyed on the edge's slot
    /// (`slot_kind = 'edge'`, migration 267, so a genuine perspective's BBAs are
    /// never touched) and return the claims they lived on. A RETRACTED row
    /// (migration 184) is kept for audit (rulings R-79, R-103).
    ///
    /// STATE-DERIVED: it acts only while the edge row is absent or out of force
    /// (`valid_to <= now()`). An edge in force at the time of the call (its
    /// owner un-retracted it, or the deferral was stale) removes nothing and
    /// reports `withdrawn = false`, so a deferral can never make it do what the
    /// edge's state does not justify. It first locks the edge row (`FOR
    /// UPDATE`), so an act in flight on the edge commits before it reads.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if a query fails.
    #[instrument(skip(conn))]
    pub async fn remove_withdrawn_edge_bbas_conn(
        conn: &mut sqlx::PgConnection,
        edge_id: Uuid,
    ) -> Result<WithdrawnEdgeBbas, DbError> {
        // Lock the row (when it exists) before reading its state: an owner's
        // act on the edge holds the row until it commits, so its deferral is
        // committed, and visible to the caller's next read, once this returns.
        let in_force: Option<bool> = sqlx::query_scalar(
            "-- VISIBILITY-EXEMPT: administrative (maintenance connection).\n\
             SELECT e.valid_to IS NULL OR e.valid_to > now() \
               FROM edges e WHERE e.id = $1 FOR UPDATE",
        )
        .bind(edge_id)
        .fetch_optional(&mut *conn)
        .await?;
        let withdrawn = !in_force.unwrap_or(false);
        if !withdrawn {
            return Ok(WithdrawnEdgeBbas::default());
        }
        let claims: Vec<Uuid> = sqlx::query_scalar(
            "WITH gone AS ( \
                 DELETE FROM mass_functions mf \
                  WHERE mf.slot_kind = 'edge' \
                    AND mf.slot_id = $1 \
                    AND mf.retracted_at IS NULL \
                 RETURNING mf.claim_id) \
             SELECT claim_id FROM gone",
        )
        .bind(edge_id)
        .fetch_all(&mut *conn)
        .await?;
        let deleted = claims.len() as u64;
        let mut distinct: Vec<Uuid> = claims;
        distinct.sort_unstable();
        distinct.dedup();
        Ok(WithdrawnEdgeBbas {
            withdrawn: true,
            deleted,
            claims: distinct,
        })
    }

    /// The edges whose BBAs outlived them: an edge slot (`slot_kind = 'edge'`,
    /// migration 267) with LIVE BBAs keyed on it whose edge is absent or out
    /// of force. An edge holding only retracted rows is not
    /// listed: the removal keeps those (migration 184), so listing it would
    /// spend the sweep's `limit` on an edge it can do nothing for. The one-shot legacy sweep
    /// (`replay_deferred_cascades --sweep-withdrawn-edge-bbas`) removes their
    /// BBAs through the same administrative path as an `edge_retract` replay.
    /// Maintenance connection only.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(conn))]
    pub async fn withdrawn_edges_with_bbas_conn(
        conn: &mut sqlx::PgConnection,
        limit: i64,
    ) -> Result<Vec<Uuid>, DbError> {
        Ok(sqlx::query_scalar(
            "-- VISIBILITY-EXEMPT: administrative (maintenance connection).\n\
             SELECT DISTINCT mf.slot_id FROM mass_functions mf \
              WHERE mf.slot_kind = 'edge' \
                AND mf.retracted_at IS NULL \
                AND NOT EXISTS (SELECT 1 FROM edges e \
                                 WHERE e.id = mf.slot_id \
                                   AND (e.valid_to IS NULL OR e.valid_to > now())) \
              ORDER BY mf.slot_id \
              LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// Why a write this session was just refused on edge `id` was refused:
    /// the edge is world-owned (administrative) or another writer's. `None`
    /// when `viewer` cannot read the edge (the caller then answers "not
    /// found", as before). Run it on the same transaction as the refused write,
    /// after [`DbError::WriteRefused`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn refusal_for<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<EdgeRefusal>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT e.owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid \
                   FROM edges e WHERE e.id = $1 /* {{EDGE_VISIBILITY:e}} */{}",
                ends_readable(viewer)
            ),
            2,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?.map(|world| {
            if world {
                EdgeRefusal::Administrative
            } else {
                EdgeRefusal::OwnedByAnotherWriter
            }
        }))
    }

    /// Retract edges by closing their validity interval instead of deleting them.
    ///
    /// This is the non-destructive counterpart to `DELETE FROM edges`. The row —
    /// and with it `properties.decided_by`, the signature, the content hash and
    /// the full provenance of who asserted what and when — survives and stays
    /// queryable; it simply stops being in force for every reader that honours
    /// [`EDGE_IN_FORCE`].
    ///
    /// Idempotent: an already-retracted edge keeps its original `valid_to`, so
    /// re-retracting does not rewrite history to a later timestamp. Returns the
    /// ids actually closed by THIS call, which is what an undo record wants.
    ///
    /// Derived artifacts (`factors`, `bp_messages`, `mass_functions`) are NOT
    /// touched here and should still be deleted by the caller: they are
    /// materializations — `factors` are built by the `edges_auto_factor` trigger,
    /// BBAs are keyed on the edge's slot (`slot_kind = 'edge'`) — so removing them is cache
    /// invalidation, not data loss, and they regenerate from live edges.
    ///
    /// # Errors
    /// `DbError::WriteRefused` (and nothing retracted) when an in-force edge
    /// this session can read was not closed: migration 117's owner-scoped
    /// UPDATE matches no row it refuses and reports success.
    /// `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    pub async fn retract(pool: &PgPool, edge_ids: &[Uuid]) -> Result<Vec<Uuid>, DbError> {
        if edge_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut tx = pool.begin().await?;
        let (closed, refused): (Vec<Uuid>, Option<Uuid>) = sqlx::query_as(
            r#"
            WITH seen AS (SELECT id FROM edges WHERE id = ANY($1) AND valid_to IS NULL),
                 done AS (
                    UPDATE edges
                       SET valid_to = now()
                     WHERE id = ANY($1)
                       AND valid_to IS NULL
                    RETURNING id)
            SELECT COALESCE((SELECT array_agg(id) FROM done), ARRAY[]::uuid[]),
                   (SELECT id FROM seen EXCEPT SELECT id FROM done LIMIT 1)
            "#,
        )
        .bind(edge_ids)
        .fetch_one(&mut *tx)
        .await?;
        if let Some(id) = refused {
            return Err(DbError::WriteRefused {
                entity: "edge".to_string(),
                id,
                action: "retract".to_string(),
            });
        }
        tx.commit().await?;
        Ok(closed)
    }

    /// True when the edge exists and is currently in force.
    ///
    /// Used as a re-derivation guard: a retracted edge must not be woken back up
    /// into a BBA by a later recompute.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn is_in_force<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        edge_id: Uuid,
    ) -> Result<bool, DbError> {
        let found: Option<bool> = sqlx::query_scalar(&format!(
            "SELECT true FROM edges e WHERE e.id = $1 AND {EDGE_IN_FORCE}"
        ))
        .bind(edge_id)
        .fetch_optional(executor)
        .await?;
        Ok(found.unwrap_or(false))
    }

    /// [`Self::is_in_force`], decided on the edge row held `FOR SHARE` until
    /// the caller's transaction ends: for a writer about to store something
    /// derived from the edge.
    ///
    /// A retraction that is already open is waited for, and its outcome is
    /// what this returns; one that starts afterwards waits for the caller to
    /// commit, so its cleanup sees what the caller stored.
    ///
    /// "Now" is the clock, not the transaction's start: a retraction that began
    /// after the caller's transaction did closes the edge at a time `now()`
    /// there is still short of.
    ///
    /// Lock order: the edge's target claim first
    /// (`MassFunctionRepository::lock_claim_for_refold`, which states it).
    ///
    /// A session that may read the edge but not update it gets no row from a
    /// locking read (the UPDATE policy filters it). For that session the answer
    /// is a plain read in a second statement, without the lock.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn))]
    pub async fn lock_in_force(
        conn: &mut sqlx::PgConnection,
        edge_id: Uuid,
    ) -> Result<bool, DbError> {
        let in_force = EDGE_IN_FORCE.replace("now()", "clock_timestamp()");
        let read = format!("SELECT {in_force} FROM edges e WHERE e.id = $1");
        let locked: Option<bool> = sqlx::query_scalar(&format!("{read} FOR SHARE"))
            .bind(edge_id)
            .fetch_optional(&mut *conn)
            .await?;
        if let Some(in_force) = locked {
            return Ok(in_force);
        }
        let found: Option<bool> = sqlx::query_scalar(&read)
            .bind(edge_id)
            .fetch_optional(&mut *conn)
            .await?;
        Ok(found.unwrap_or(false))
    }

    /// Lock `edge_ids` as [`Self::lock_in_force`] does, all in one statement and
    /// in id order, and return `(edge, target)` of each that is in force under
    /// the lock. Neither can change until the transaction ends.
    ///
    /// Maintenance connection only: an edge the session may not update is not
    /// returned.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, edge_ids))]
    pub async fn lock_targets_in_force(
        conn: &mut sqlx::PgConnection,
        edge_ids: &[Uuid],
    ) -> Result<Vec<(Uuid, Uuid)>, DbError> {
        let in_force = EDGE_IN_FORCE.replace("now()", "clock_timestamp()");
        Ok(sqlx::query_as(&format!(
            "-- VISIBILITY-EXEMPT: maintenance lock; the caller's own selection of edges, read on the privileged connection.\n\
             SELECT e.id, e.target_id FROM edges e \
              WHERE e.id = ANY($1) AND {in_force} ORDER BY e.id FOR SHARE"
        ))
        .bind(edge_ids)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// Whether `to` is reachable from `from` along IN-FORCE edges whose
    /// relationship is one of `relationships`, followed source -> target
    /// (backlog 41d7b27a: the cycle guard for the workflow references
    /// `invokes` and `depends_on`). `from == to` answers true.
    ///
    /// A writer about to add `a -rel-> b` asks `reaches(b, a)`: true means the
    /// new edge would close a cycle. The walk is a recursive `UNION`, which
    /// discards a node already reached, so it terminates on a graph that
    /// already holds a cycle.
    ///
    /// The walk runs in migration 254's SECURITY DEFINER
    /// `public.epigraph_edges_reach`, which reads every in-force edge whatever
    /// the session's stamp (backlog 7149132e): a cycle closed through an edge
    /// the caller cannot read is still a cycle. It returns only the boolean,
    /// so the caller learns nothing about which edges closed the path. The
    /// definer walks only `invokes`, `executes` and `depends_on` and refuses
    /// any other relationship (22023, surfaced as `QueryFailed`).
    ///
    /// It first takes a transaction-scoped advisory lock keyed on the walked
    /// relationship set, held until the caller's transaction ends. Two
    /// concurrent writers of `a -rel-> b` and `b -rel-> a` then check and
    /// insert one after the other: the second's walk runs on a fresh READ
    /// COMMITTED snapshot that sees the first's committed edge, so the pair
    /// cannot both pass and commit a 2-cycle. Call it on the transaction that
    /// then writes the edge. The lock and the walk are two statements on
    /// purpose: the definer is STABLE and reads its calling statement's
    /// snapshot, so the walk's statement must start after the lock is held.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails, including
    /// on a database without migration 254 (42883): the guard fails closed.
    #[instrument(skip(conn))]
    pub async fn reaches_in_force_conn(
        conn: &mut sqlx::PgConnection,
        from: Uuid,
        to: Uuid,
        relationships: &[&str],
    ) -> Result<bool, DbError> {
        let rels: Vec<String> = relationships.iter().map(|r| (*r).to_string()).collect();
        let mut key: Vec<&str> = relationships.to_vec();
        key.sort_unstable();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("edges.reaches:{}", key.join(",")))
            .execute(&mut *conn)
            .await?;
        let reached: bool = sqlx::query_scalar("SELECT public.epigraph_edges_reach($1, $2, $3)")
            .bind(from)
            .bind(to)
            .bind(&rels)
            .fetch_one(&mut *conn)
            .await?;
        Ok(reached)
    }

    /// Get edges by target entity
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn get_by_target<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        target_id: Uuid,
        target_type: &str,
    ) -> Result<Vec<EdgeRow>, DbError> {
        // MACRO SITE — static bypass-bool spelling; `sqlx::query!` cannot be
        // spliced. This is the STATIC TRANSCRIPTION of
        // `Viewer::edge_predicate_fragment` (PR-13): the co-ownership
        // INTERSECTION, not the plain predicate. Same arity and the SAME two
        // binds as before — `co_owner_group_id` (migration 072) reads the group
        // array a second time. A cross-group edge is visible only to a
        // principal in BOTH groups; `co_owner_group_id IS NULL` is the
        // single-owner case and short-circuits.
        let rows = sqlx::query!(
            r#"
            SELECT id, source_id, source_type, target_id, target_type, relationship, properties, valid_from, valid_to
            FROM edges
            WHERE target_id = $1 AND target_type = $2
              AND ($3::bool OR visibility = 'public'
                   OR (owner_group_id = ANY($4::uuid[])
                       AND (co_owner_group_id IS NULL
                            OR co_owner_group_id = ANY($4::uuid[]))))
            ORDER BY created_at DESC
            "#,
            target_id,
            target_type,
            viewer.bypass_bind(),
            viewer.group_bind().unwrap_or(&[]),
        )
        .fetch_all(executor)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| EdgeRow {
                id: row.id,
                source_id: row.source_id,
                source_type: row.source_type,
                target_id: row.target_id,
                target_type: row.target_type,
                relationship: row.relationship,
                properties: row.properties,
                valid_from: row.valid_from,
                valid_to: row.valid_to,
            })
            .collect())
    }

    /// Get edges by relationship type, in every stored spelling of a
    /// case-folded relationship (`relationship_spellings`).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn get_by_relationship<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        relationship: &str,
    ) -> Result<Vec<EdgeRow>, DbError> {
        // MACRO SITE — static bypass-bool spelling; `sqlx::query!` cannot be
        // spliced. This is the STATIC TRANSCRIPTION of
        // `Viewer::edge_predicate_fragment` (PR-13): the co-ownership
        // INTERSECTION, not the plain predicate. Same arity and the SAME two
        // binds as before — `co_owner_group_id` (migration 072) reads the group
        // array a second time. A cross-group edge is visible only to a
        // principal in BOTH groups; `co_owner_group_id IS NULL` is the
        // single-owner case and short-circuits.
        let rows = sqlx::query!(
            r#"
            SELECT id, source_id, source_type, target_id, target_type, relationship, properties, valid_from, valid_to
            FROM edges
            WHERE relationship = ANY($1::text[])
              AND ($2::bool OR visibility = 'public'
                   OR (owner_group_id = ANY($3::uuid[])
                       AND (co_owner_group_id IS NULL
                            OR co_owner_group_id = ANY($3::uuid[]))))
            ORDER BY created_at DESC
            "#,
            &relationship_spellings(relationship)[..],
            viewer.bypass_bind(),
            viewer.group_bind().unwrap_or(&[]),
        )
        .fetch_all(executor)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| EdgeRow {
                id: row.id,
                source_id: row.source_id,
                source_type: row.source_type,
                target_id: row.target_id,
                target_type: row.target_type,
                relationship: row.relationship,
                properties: row.properties,
                valid_from: row.valid_from,
                valid_to: row.valid_to,
            })
            .collect())
    }

    /// Get edges between two specific entities
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn get_between<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
    ) -> Result<Vec<EdgeRow>, DbError> {
        // MACRO SITE — static bypass-bool spelling; `sqlx::query!` cannot be
        // spliced. This is the STATIC TRANSCRIPTION of
        // `Viewer::edge_predicate_fragment` (PR-13): the co-ownership
        // INTERSECTION, not the plain predicate. Same arity and the SAME two
        // binds as before — `co_owner_group_id` (migration 072) reads the group
        // array a second time. A cross-group edge is visible only to a
        // principal in BOTH groups; `co_owner_group_id IS NULL` is the
        // single-owner case and short-circuits.
        let rows = sqlx::query!(
            r#"
            SELECT id, source_id, source_type, target_id, target_type, relationship, properties, valid_from, valid_to
            FROM edges
            WHERE source_id = $1 AND source_type = $2
              AND target_id = $3 AND target_type = $4
              AND ($5::bool OR visibility = 'public'
                   OR (owner_group_id = ANY($6::uuid[])
                       AND (co_owner_group_id IS NULL
                            OR co_owner_group_id = ANY($6::uuid[]))))
            ORDER BY created_at DESC
            "#,
            source_id,
            source_type,
            target_id,
            target_type,
            viewer.bypass_bind(),
            viewer.group_bind().unwrap_or(&[]),
        )
        .fetch_all(executor)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| EdgeRow {
                id: row.id,
                source_id: row.source_id,
                source_type: row.source_type,
                target_id: row.target_id,
                target_type: row.target_type,
                relationship: row.relationship,
                properties: row.properties,
                valid_from: row.valid_from,
                valid_to: row.valid_to,
            })
            .collect())
    }

    /// The in-force epistemic edges between a claim of one page of a walk and
    /// a claim of that page or of an EARLIER one, as `viewer` may read them:
    /// [`Self::links_among_claims`] with the links that cross a page boundary.
    /// Each link is found once in a whole walk, on the page that holds its
    /// later end, so a view that keeps the pages it has loaded can draw it as
    /// soon as both ends are there.
    ///
    /// Earlier is read from the walk itself ([`PageLinkScope`]): the scope's
    /// claims the viewer may read, on the page's side of the walk's start and
    /// at or before the page's last row. Relationships, retraction and the
    /// edge predicate are those of [`Self::links_among_claims`]. Links with
    /// both ends on the page come first, then the crossing ones, each oldest
    /// first, so a cap cuts crossing links before it cuts the page's own.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, scope), fields(page = scope.page.len()))]
    pub async fn links_onto_page<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        scope: &PageLinkScope<'_>,
        limit: i64,
    ) -> Result<Vec<ClaimLinkRow>, DbError> {
        if scope.page.is_empty() {
            return Ok(Vec::new());
        }
        let relationships: Vec<String> = crate::CONTEXT_EPISTEMIC_RELATIONSHIPS
            .iter()
            .map(|r| (*r).to_string())
            .collect();
        let (served, start) = match scope.order {
            crate::ClaimSortOrder::Asc => ("<=", ">="),
            crate::ClaimSortOrder::Desc => (">=", "<="),
        };
        let sql = viewer.splice(
            &format!(
                r#"
            WITH walked AS (
                SELECT c.id
                FROM claims c
                WHERE c.id = ANY($2)
                  AND (c.created_at, c.id) {served} ($3::timestamptz, $4::uuid)
                  AND ($5::timestamptz IS NULL OR c.created_at {start} $5)
                  AND ($6::bool IS NULL OR COALESCE(c.is_current, true) = $6)
                  /* {{VISIBILITY:c}} */
            )
            SELECT e.id, e.source_id, e.target_id, lower(e.relationship) AS relationship
            FROM edges e
            WHERE e.source_type = 'claim' AND e.target_type = 'claim'
              AND (   (e.source_id = ANY($1)
                       AND (e.target_id = ANY($1) OR e.target_id IN (SELECT id FROM walked)))
                   OR (e.target_id = ANY($1) AND e.source_id IN (SELECT id FROM walked)))
              AND lower(e.relationship) = ANY($7)
              AND (e.valid_to IS NULL OR e.valid_to > now())
              /* {{EDGE_VISIBILITY:e}} */
            ORDER BY (e.source_id = ANY($1) AND e.target_id = ANY($1)) DESC,
                     e.created_at, e.id
            LIMIT $8
            "#
            ),
            9,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, Uuid, String)>(&sql)
            .bind(scope.page)
            .bind(scope.among)
            .bind(scope.last.created_at)
            .bind(scope.last.id)
            .bind(scope.start)
            .bind(scope.is_current)
            .bind(&relationships)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await?;
        Ok(rows
            .into_iter()
            .map(|(id, source_id, target_id, relationship)| ClaimLinkRow {
                id,
                source_id,
                target_id,
                relationship,
            })
            .collect())
    }

    /// The in-force epistemic edges whose two endpoints are BOTH claims in
    /// `claim_ids`, as `viewer` may read them: the links among a page of
    /// claims, for a view that draws the page with its connections (a
    /// timeline; backlog ea26d7aa).
    ///
    /// * relationships: [`crate::CONTEXT_EPISTEMIC_RELATIONSHIPS`], matched
    ///   case-insensitively (the relationship text is stored in both cases);
    /// * retracted edges are excluded (`valid_to` set and past);
    /// * an edge the viewer may not read is absent even when it may read both
    ///   endpoints (the edge predicate, co-ownership included);
    /// * oldest first, at most `limit` rows. Ask for one more than the cap to
    ///   learn whether more exist.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, claim_ids), fields(id_count = claim_ids.len()))]
    pub async fn links_among_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_ids: &[Uuid],
        limit: i64,
    ) -> Result<Vec<ClaimLinkRow>, DbError> {
        if claim_ids.is_empty() {
            return Ok(Vec::new());
        }
        let relationships: Vec<String> = crate::CONTEXT_EPISTEMIC_RELATIONSHIPS
            .iter()
            .map(|r| (*r).to_string())
            .collect();
        let sql = viewer.splice(
            r#"
            SELECT e.id, e.source_id, e.target_id, lower(e.relationship) AS relationship
            FROM edges e
            WHERE e.source_type = 'claim' AND e.target_type = 'claim'
              AND e.source_id = ANY($1) AND e.target_id = ANY($1)
              AND lower(e.relationship) = ANY($2)
              AND (e.valid_to IS NULL OR e.valid_to > now())
              /* {EDGE_VISIBILITY:e} */
            ORDER BY e.created_at, e.id
            LIMIT $3
            "#,
            4,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, Uuid, String)>(&sql)
            .bind(claim_ids)
            .bind(&relationships)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await?;
        Ok(rows
            .into_iter()
            .map(|(id, source_id, target_id, relationship)| ClaimLinkRow {
                id,
                source_id,
                target_id,
                relationship,
            })
            .collect())
    }

    /// List edges with AND-composed filters.
    ///
    /// Each parameter is optional; null parameters are skipped via the
    /// `($N::T IS NULL OR column = $N)` pattern, so callers can pass any
    /// combination of source/target/relationship/type filters and the result
    /// is the intersection. An edge is returned only when `viewer` can read the
    /// edge and both of its ends. Ordered by `valid_from DESC NULLS LAST, id`
    /// for stable pagination.
    ///
    /// This replaces the legacy first-non-null filter cascade in
    /// `routes::edges::list_edges`. Drainer GET-then-POST guards rely on
    /// composing multiple filters at the SQL layer.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, viewer))]
    #[allow(clippy::too_many_arguments)]
    pub async fn list_filtered(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        source_id: Option<Uuid>,
        target_id: Option<Uuid>,
        relationship: Option<&str>,
        source_type: Option<&str>,
        target_type: Option<&str>,
        limit: i64,
    ) -> Result<Vec<EdgeRow>, DbError> {
        // A relationship filter matches every stored spelling of a case-folded
        // relationship (`relationship_spellings`), so `?relationship=SUPPORTS`
        // and `?relationship=supports` return the same rows, legacy upper-case
        // ones included.
        let spellings = relationship.map(relationship_spellings);
        let args = || {
            let mut args = PgArguments::default();
            args.add(source_id)?;
            args.add(target_id)?;
            args.add(&spellings)?;
            args.add(source_type)?;
            args.add(target_type)?;
            Ok(args)
        };
        readable_page(
            conn,
            viewer,
            "($1::uuid IS NULL OR e.source_id = $1) \
             AND ($2::uuid IS NULL OR e.target_id = $2) \
             AND ($3::text[] IS NULL OR e.relationship = ANY($3::text[])) \
             AND ($4::text IS NULL OR e.source_type = $4) \
             AND ($5::text IS NULL OR e.target_type = $5)",
            "e.valid_from DESC NULLS LAST, e.id",
            args,
            limit,
        )
        .await
    }

    /// The newest `limit` edges in force ([`EDGE_IN_FORCE`]) that `viewer` can
    /// read, with both of their ends. The graph views built on it (`GET /api/v1/graph/edges` and
    /// `/graph/full`) report no `valid_to`, so a retired edge must not reach
    /// them.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn, viewer))]
    pub async fn list_all(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        limit: i64,
    ) -> Result<Vec<EdgeRow>, DbError> {
        readable_page(
            conn,
            viewer,
            EDGE_IN_FORCE,
            "e.created_at DESC, e.id",
            || Ok(PgArguments::default()),
            limit,
        )
        .await
    }

    /// Patch an edge's lifecycle fields.
    ///
    /// Sets `valid_to` (when `Some`) and shallow-merges `properties_merge`
    /// (when `Some`) via JSONB `||`. Both arguments are optional but at least
    /// one must be `Some` to do useful work — the route layer enforces that.
    ///
    /// Returns the updated row. Returns `DbError::NotFound` if `id` doesn't
    /// exist (the underlying query returns no row).
    ///
    /// # Errors
    /// - `DbError::NotFound` if the edge doesn't exist
    /// - `DbError::QueryFailed` if the database query fails
    ///
    /// # Why this takes a connection rather than a `&PgPool`
    ///
    /// `edges` is tier-A under migration 077. An UPDATE on an unstamped session
    /// can only reach a row whose `edges_tenancy` USING admits it (a public
    /// edge), and it can only keep that row if the WITH CHECK admits it too.
    /// Both transports (the MCP `patch_edge` tool and the HTTP route) run this
    /// on the caller's stamped transaction and emit their events on the same
    /// one. It takes the connection, not a generic executor, because it runs
    /// two statements: the public-plan guard below, then the UPDATE.
    ///
    /// # A workflow's `executes` edge (`WEX01`, `WEX02`)
    ///
    /// Before anything is written, [`Self::refuse_plan_executes`] refuses a
    /// public plan's `executes` edge to everyone, and any other `executes` edge
    /// of a workflow to a caller that is no live admin of the workflow's owner
    /// group. A workflow the caller cannot read answers `DbError::NotFound`.
    #[instrument(skip(conn, properties_merge))]
    pub async fn update_valid_to_and_properties(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        valid_to: Option<chrono::DateTime<chrono::Utc>>,
        properties_merge: Option<serde_json::Value>,
    ) -> Result<EdgeRow, DbError> {
        Self::refuse_plan_executes(&mut *conn, id).await?;
        // Migration 117 made UPDATE on `edges` owner-scoped with a RESTRICTIVE
        // USING clause, so an edge this session can READ but not update (a
        // world-owned edge between two public claims, another group's edge)
        // matches zero rows WITHOUT an error. `seen` reads the row under the
        // statement's snapshot, so the one statement tells "no such edge"
        // (`NotFound`) from "refused" (`WriteRefused`) instead of reporting a
        // refused patch as a missing edge.
        let row = sqlx::query!(
            r#"
            WITH seen AS (SELECT 1 FROM edges WHERE id = $1),
                 upd AS (
                    UPDATE edges
                    SET valid_to = COALESCE($2, valid_to),
                        properties = CASE
                            WHEN $3::jsonb IS NULL THEN properties
                            ELSE properties || $3::jsonb
                        END
                    WHERE id = $1
                    RETURNING id, source_id, source_type, target_id, target_type, relationship,
                              properties, valid_from, valid_to)
            SELECT upd.id AS "id?", upd.source_id AS "source_id?",
                   upd.source_type AS "source_type?", upd.target_id AS "target_id?",
                   upd.target_type AS "target_type?", upd.relationship AS "relationship?",
                   upd.properties AS "properties?", upd.valid_from AS "valid_from?",
                   upd.valid_to AS "valid_to?",
                   EXISTS (SELECT 1 FROM seen) AS "visible!"
              FROM (SELECT 1) AS one LEFT JOIN upd ON true
            "#,
            id,
            valid_to,
            properties_merge,
        )
        .fetch_one(&mut *conn)
        .await?;

        match (
            row.id,
            row.source_id,
            row.source_type,
            row.target_id,
            row.target_type,
            row.relationship,
            row.properties,
        ) {
            (
                Some(id),
                Some(source_id),
                Some(source_type),
                Some(target_id),
                Some(target_type),
                Some(relationship),
                Some(properties),
            ) => Ok(EdgeRow {
                id,
                source_id,
                source_type,
                target_id,
                target_type,
                relationship,
                properties,
                valid_from: row.valid_from,
                valid_to: row.valid_to,
            }),
            _ if row.visible => Err(DbError::WriteRefused {
                entity: "edge".to_string(),
                id,
                action: "update".to_string(),
            }),
            _ => Err(DbError::NotFound {
                entity: "edge".to_string(),
                id,
            }),
        }
    }

    /// Delete an edge by ID
    ///
    /// # Returns
    /// Returns `true` if the edge was deleted, `false` if it didn't exist.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(conn))]
    /// Take a single edge out of force.
    ///
    /// Named `retract_by_id` rather than `delete` because it no longer deletes:
    /// edge removal is a RETRACTION throughout this codebase. The row survives
    /// with `valid_to` closed, so `properties.decided_by`, the signature and the
    /// content hash stay queryable and the act is reversible.
    ///
    /// Returns `true` when this call closed the row, `false` when the edge does
    /// not exist OR was already retracted. Callers that raise a 404 on `false`
    /// therefore also 404 a double-retract, which matches the previous
    /// delete-twice behaviour.
    ///
    /// Takes the connection for the same reason as
    /// [`Self::update_valid_to_and_properties`]: both transports run it on the
    /// caller's stamped transaction, and it runs the public-plan guard first.
    ///
    /// # Errors
    /// `DbError::Refused` (authority) and nothing retracted when the edge is an
    /// `executes` edge of a PUBLIC workflow (`WEX01`), or of any workflow whose
    /// owner group the caller does not administer (`WEX02`):
    /// [`Self::refuse_plan_executes`]. A workflow the caller cannot read
    /// answers `false`, as an edge that does not exist.
    /// `DbError::WriteRefused` when the edge is in force and readable by this
    /// session but row security refused the retraction (migration 117's
    /// owner-scoped UPDATE matches zero rows without an error; `open` reads the
    /// row under the statement's snapshot to tell the two apart).
    pub async fn retract_by_id(conn: &mut sqlx::PgConnection, id: Uuid) -> Result<bool, DbError> {
        // A plan the caller cannot read answers as an edge it cannot see.
        match Self::refuse_plan_executes(&mut *conn, id).await {
            Err(DbError::NotFound { .. }) => return Ok(false),
            guard => guard?,
        }
        let r = sqlx::query!(
            r#"
            WITH open AS (SELECT 1 FROM edges WHERE id = $1 AND valid_to IS NULL),
                 upd AS (
                    UPDATE edges
                       SET valid_to = now()
                     WHERE id = $1
                       AND valid_to IS NULL
                    RETURNING 1)
            SELECT (SELECT count(*) FROM open) AS "open!", (SELECT count(*) FROM upd) AS "closed!"
            "#,
            id
        )
        .fetch_one(&mut *conn)
        .await?;
        let (open, closed) = (r.open, r.closed);

        if closed < open {
            return Err(DbError::WriteRefused {
                entity: "edge".to_string(),
                id,
                action: "retract".to_string(),
            });
        }
        Ok(closed > 0)
    }

    /// The one guard of the generic patch and retraction over a workflow's
    /// `executes` edge (migration 413's guard, backlog 526f35fd; ruling
    /// a0d4b610, backlog 8aa55f85). Rewriting or withdrawing a plan's
    /// membership is a retirement, so the PLAN's owner group decides, never the
    /// edge's:
    ///
    /// | edge and plan | answer |
    /// |---|---|
    /// | not an `executes` edge from a workflow, or an edge this session cannot see | `Ok`: the statement that follows decides |
    /// | a public edge of a PUBLIC plan | refused `WEX01` for everyone: its membership changes only through `delete_step` and `add_step` |
    /// | a plan row the caller cannot read | `DbError::NotFound`, the answer an unknown edge gets |
    /// | any other (a group-private plan, or a public plan whose step was restricted into a group) | a live ADMIN of the plan row's owner group ([`Control::Admin`]), else refused `WEX02` |
    ///
    /// Both refusals are `DbError::Refused` of kind authority opening with
    /// their code ([`crate::refusal_codes::PUBLIC_PLAN_EXECUTES_REFUSED`],
    /// [`crate::refusal_codes::PLAN_EXECUTES_NEEDS_ADMIN`]).
    ///
    /// The caller is the session principal the transaction was stamped from,
    /// and the answer is that caller's on every login: whether the plan row is
    /// readable is asked of the stamp's own groups, not left to row security,
    /// which filters nothing on a login that bypasses it. A session with no
    /// principal administers nothing and is refused.
    ///
    /// Retracted edges are refused too (a `valid_to` rewrite would put one back
    /// in force). The relationship is compared case-folded, as the plan
    /// readers' legacy rows require.
    async fn refuse_plan_executes(conn: &mut sqlx::PgConnection, id: Uuid) -> Result<(), DbError> {
        // Edge public, plan owner group, plan public, session principal. The
        // two plan columns are NULL when the caller cannot read the plan row.
        type PlanEdgeRow = (bool, Option<Uuid>, Option<bool>, Option<Uuid>);
        // Runtime-checked, not `query!`: no new statement enters the offline
        // cache.
        let row: Option<PlanEdgeRow> = sqlx::query_as(
            "SELECT e.visibility = 'public', \
                    w.owner_group_id, \
                    w.visibility = 'public', \
                    public.epigraph_principal_id() \
               FROM edges e \
               LEFT JOIN workflows w \
                 ON w.id = e.source_id \
                AND (w.visibility = 'public' \
                     OR w.owner_group_id = ANY (public.epigraph_session_groups()::uuid[])) \
              WHERE e.id = $1 \
                AND e.source_type = 'workflow' \
                AND lower(e.relationship) = 'executes'",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
        let Some((edge_public, plan_group, plan_public, principal)) = row else {
            return Ok(());
        };
        let (Some(plan_group), Some(plan_public)) = (plan_group, plan_public) else {
            return Err(DbError::NotFound {
                entity: "edge".to_string(),
                id,
            });
        };
        if edge_public && plan_public {
            return Err(DbError::Refused {
                kind: crate::errors::RefusalKind::Authority,
                message: format!(
                    "{}: edge {id} is an `executes` edge of a public workflow; patch_edge and \
                     delete_edge do not change a public plan's membership. Take the step out \
                     with delete_step, which needs live authority over the workflow; nothing \
                     was changed",
                    crate::refusal_codes::PUBLIC_PLAN_EXECUTES_REFUSED
                ),
            });
        }
        let held = match principal {
            Some(agent) => {
                GroupMembershipRepository::owner_group_control_conn(
                    &mut *conn,
                    agent,
                    plan_group,
                    ControlVerb::Content,
                )
                .await?
            }
            None => None,
        };
        if Control::Admin.admits(held) {
            return Ok(());
        }
        Err(DbError::Refused {
            kind: crate::errors::RefusalKind::Authority,
            message: format!(
                "{}: edge {id} is an `executes` edge of a workflow; changing or retracting it \
                 changes the plan's membership, which needs a live admin of the workflow's \
                 owner group, and the caller is not one; nothing was changed",
                crate::refusal_codes::PLAN_EXECUTES_NEEDS_ADMIN
            ),
        })
    }

    /// Put back in force ONE edge a recorded retraction took out of force: the
    /// exact inverse of [`Self::retract_by_id`] for an undo manifest.
    ///
    /// Compare-and-swap on the retraction's own stamp: the row's `valid_to`
    /// is cleared only while it is still exactly `retracted_at` (the value
    /// the retraction left, as the manifest recorded it read back from the
    /// row). An edge retracted again since, put back by someone else, or never
    /// retracted by that act keeps its state, and the call returns `false`.
    /// A second reversal therefore changes nothing.
    ///
    /// Run it on the act's privileged (maintenance) connection: migration
    /// 117's owner-scoped UPDATE matches no row an application session may not
    /// update, and that reads as `false` here, not as a refusal. An edge whose
    /// return would duplicate an in-force row under a unique index (090/175's
    /// symmetric matcher index) raises the database's 23505; a caller that
    /// wants to hold such an edge and go on wraps the call in a savepoint.
    ///
    /// # Errors
    /// `DbError::QueryFailed` when the statement fails (including 23505).
    #[instrument(skip(conn))]
    pub async fn unretract_at_stamp_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        retracted_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, DbError> {
        // Runtime-checked, not `query!`: no new statement enters the offline
        // cache, which CI's migration runner cannot refresh first.
        let n = sqlx::query(
            "-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.\n\
             UPDATE edges SET valid_to = NULL WHERE id = $1 AND valid_to = $2",
        )
        .bind(id)
        .bind(retracted_at)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    /// Delete all edges between two entities
    ///
    /// # Returns
    /// Returns the number of edges deleted.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool))]
    /// Take every edge between two entities out of force.
    ///
    /// Retraction, not deletion — see [`Self::retract_by_id`]. Currently has no
    /// callers in the workspace; converted anyway so a future caller cannot reach
    /// for a hard-delete primitive that should not exist.
    pub async fn retract_between(
        pool: &PgPool,
        source_id: Uuid,
        source_type: &str,
        target_id: Uuid,
        target_type: &str,
    ) -> Result<u64, DbError> {
        // Checked, in a transaction: an in-force edge this session can read
        // but not retract (migration 117) refuses the whole call.
        let mut tx = pool.begin().await?;
        let r = sqlx::query!(
            r#"
            WITH seen AS (
                    SELECT 1 FROM edges
                     WHERE source_id = $1 AND source_type = $2
                       AND target_id = $3 AND target_type = $4
                       AND valid_to IS NULL),
                 done AS (
                    UPDATE edges
                       SET valid_to = now()
                    WHERE source_id = $1 AND source_type = $2
                      AND target_id = $3 AND target_type = $4
                      AND valid_to IS NULL
                    RETURNING 1)
            SELECT (SELECT count(*) FROM seen) AS "seen!", (SELECT count(*) FROM done) AS "done!"
            "#,
            source_id,
            source_type,
            target_id,
            target_type
        )
        .fetch_one(&mut *tx)
        .await?;
        let changed =
            super::require_all_changed("edge from", source_id, "retract", (r.seen, r.done))?;
        tx.commit().await?;
        Ok(changed)
    }

    /// Count edges for an entity (as either source or target)
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn count_for_entity<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        entity_id: Uuid,
        entity_type: &str,
    ) -> Result<i64, DbError> {
        // MACRO SITE. PARENTHESES: the pre-existing predicate is an OR chain,
        // and AND binds tighter, so the visibility term is ANDed to the whole
        // disjunction rather than to its last arm. The visibility term is the
        // static transcription of `Viewer::edge_predicate_fragment` (PR-13),
        // whose own internal parenthesisation matters for the same reason: the
        // co-ownership conjunct must bind to `owner_group_id = ANY(...)`, NOT
        // to the whole `visibility = 'public' OR ...` disjunction — otherwise a
        // PUBLIC edge would be hidden from a viewer outside its co-owner group.
        let row = sqlx::query!(
            r#"
            SELECT COUNT(*) as count
            FROM edges
            WHERE ((source_id = $1 AND source_type = $2)
                OR (target_id = $1 AND target_type = $2))
              AND ($3::bool OR visibility = 'public'
                   OR (owner_group_id = ANY($4::uuid[])
                       AND (co_owner_group_id IS NULL
                            OR co_owner_group_id = ANY($4::uuid[]))))
            "#,
            entity_id,
            entity_type,
            viewer.bypass_bind(),
            viewer.group_bind().unwrap_or(&[]),
        )
        .fetch_one(executor)
        .await?;

        Ok(row.count.unwrap_or(0))
    }

    /// Get claims attributed to an agent via ATTRIBUTED_TO edges.
    ///
    /// Traverses in-force `ATTRIBUTED_TO` edges (claim → agent) to find all claims
    /// attributed to the given agent. Supports pagination and minimum truth
    /// value filtering.
    ///
    /// This implements `prov:wasAttributedTo` traversal for W3C PROV-O compliance.
    ///
    /// # Arguments
    /// * `pool` - Database connection pool
    /// * `agent_id` - The agent UUID to find attributed claims for
    /// * `min_truth` - Minimum truth value filter (inclusive). It is role-aware
    ///   (backlog ef58c6ad): a compound's cached `truth_value` is a fold of
    ///   its own BBAs, not a belief, so under a gate (`min_truth > 0`) a
    ///   compound is excluded; at `0` the gate is vacuous and every attributed
    ///   claim, compounds included, is listed.
    /// * `limit` - Maximum number of results
    /// * `offset` - Number of results to skip
    ///
    /// # Returns
    /// Tuples of (claim fields, edge properties) for each attributed claim.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn get_claims_attributed_to<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        agent_id: Uuid,
        min_truth: f64,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AttributedClaimRow>, DbError> {
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT c.id, c.content, c.truth_value, c.agent_id,
                   c.trace_id, c.created_at, c.updated_at,
                   e.properties AS edge_properties
            FROM edges e
            JOIN claims c ON e.source_id = c.id
            WHERE e.target_id = $1
              AND e.target_type = 'agent'
              AND e.source_type = 'claim'
              AND e.relationship IN ('attributed_to', 'ATTRIBUTED_TO')
              AND (e.valid_to IS NULL OR e.valid_to > now())
              AND {gate}
              /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:c}} */
            ORDER BY c.created_at DESC
            LIMIT $3 OFFSET $4
            "#,
                gate = attribution_truth_gate(),
            ),
            5,
        );
        let mut q = sqlx::query_as::<_, AttributedClaimRow>(&sql)
            .bind(agent_id)
            .bind(min_truth)
            .bind(limit)
            .bind(offset);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await?;

        Ok(rows)
    }

    /// Count claims attributed to an agent via ATTRIBUTED_TO edges, under the
    /// same role-aware truth gate as [`Self::get_claims_attributed_to`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn count_claims_attributed_to<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        agent_id: Uuid,
        min_truth: f64,
    ) -> Result<i64, DbError> {
        let sql = viewer.splice(
            &format!(
                r#"
            SELECT COUNT(*)
            FROM edges e
            JOIN claims c ON e.source_id = c.id
            WHERE e.target_id = $1
              AND e.target_type = 'agent'
              AND e.source_type = 'claim'
              AND e.relationship IN ('attributed_to', 'ATTRIBUTED_TO')
              AND (e.valid_to IS NULL OR e.valid_to > now())
              AND {gate}
              /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:c}} */
            "#,
                gate = attribution_truth_gate(),
            ),
            3,
        );
        let mut q = sqlx::query_as::<_, (i64,)>(&sql)
            .bind(agent_id)
            .bind(min_truth);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let row: (i64,) = q.fetch_one(executor).await?;

        Ok(row.0)
    }
}

/// The attribution readers' truth gate on `$2` over their `claims c` row
/// (backlog ef58c6ad): with `$2 > 0` a claim passes when it is a
/// non-compound whose `truth_value` reaches `$2`; a compound
/// (`claim_role::IS_COMPOUND_SQL`) has no belief of its own to reach it and
/// is excluded. With `$2 <= 0` the gate is vacuous and every claim passes, as
/// the old `c.truth_value >= $2` did. One spelling for the list and its
/// count, so the two describe one set.
fn attribution_truth_gate() -> String {
    format!(
        "($2 <= 0 OR (c.truth_value >= $2 AND NOT {compound}))",
        compound = crate::repos::claim_role::is_compound_sql("c"),
    )
}

/// Row type for claims attributed to an agent via ATTRIBUTED_TO edges
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AttributedClaimRow {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub agent_id: Uuid,
    pub trace_id: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub edge_properties: serde_json::Value,
}

#[cfg(test)]
mod tests {
    #[sqlx::test(migrations = "../../migrations")]
    async fn test_edge_crud(_pool: sqlx::PgPool) {
        // Placeholder: full CRUD coverage is in tests/edge_tests.rs
    }
}

#[cfg(test)]
mod valid_to_enforcement_tests {
    //! These pin the ONE property that makes soft retraction worth having:
    //! a retracted edge must disappear from the derivation selector. Before
    //! `EDGE_IN_FORCE`, setting `valid_to` changed nothing observable, which is
    //! precisely why retirement resorted to DELETE.

    #[test]
    fn predicate_is_null_first_and_time_bounded() {
        // Guards against a rewrite to a bare `valid_to IS NULL`, which would
        // treat a future-dated retraction as already retracted, and against a
        // bare `valid_to > now()`, which would treat every ordinary atemporal
        // edge (valid_to NULL — 987,851 of 987,857 rows) as retracted and
        // silently blank the graph.
        assert!(super::EDGE_IN_FORCE.contains("valid_to IS NULL"));
        assert!(super::EDGE_IN_FORCE.contains("valid_to > now()"));
        assert!(super::EDGE_IN_FORCE.contains(" OR "));
    }
}
