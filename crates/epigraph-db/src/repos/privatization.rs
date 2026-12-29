//! D4 privatization: the selection pass, the boundary survey, and the
//! actor-scoped rendering pass.
//!
//! This is the first Rust caller of `epigraph_privatization_closure` and
//! `epigraph_content_lineage_hull` (migration 080). Everything in this module
//! is READ-ONLY: it computes what a privatization *would* select. Persisting a
//! plan, approving it, applying it and reverting it are not here — see
//! "What this module deliberately does not do" below.
//!
//! # Two passes, two authorities — and why they are two functions
//!
//! FINAL-PLAN §6.5.2 records a previous revision of this design that shipped a
//! cross-tenant read oracle. The fix is a split that has to be visible at the
//! signature, because both halves are single-argument changes away from being
//! wrong in opposite directions:
//!
//! * **Selection** ([`PrivatizationRepository::select_closure`],
//!   [`PrivatizationRepository::select_content_lineage_hull`],
//!   [`PrivatizationRepository::boundary_edge_counts`],
//!   [`PrivatizationRepository::authors_losing_own_claims`]) runs **unfiltered**,
//!   under a bypass viewer. It must be unfiltered: a selection narrowed to what
//!   the actor can see would silently omit exactly the rows privatization
//!   exists to catch, and report success.
//! * **Rendering** ([`PrivatizationRepository::visible_previews`],
//!   [`PrivatizationRepository::visible_boundary_edges`]) runs under the
//!   **actor's own** viewer. An entity the actor cannot read contributes to a
//!   COUNT and never contributes an id or a byte of content.
//!
//! Getting this backwards produces either a wrong plan (filtering selection) or
//! the oracle (filtering nothing). The asymmetry is the design:
//! **counts are not re-filtered; ids and content are.**
//!
//! ## How much of that split the compiler enforces, stated plainly
//!
//! Not much, and the honest accounting matters more than the claim. The two
//! rendering functions REFUSE a bypass viewer at runtime, so that direction —
//! the one whose fail-open is a disclosure — holds in a release build. The six
//! selection functions carry `debug_assert!` only, which is compiled out under
//! the default release profile; their fail-open is an under-selected plan,
//! which is wrong but visible. What no guard here provides is a TYPE-level
//! distinction between the two passes' outputs: [`SelectedClaim`] and
//! [`ItemPreview`] carry a `Uuid` apiece and the compiler cannot tell a caller
//! which one it is holding. **Closing that is an obligation on whichever slice
//! first gives this module a caller that reaches the wire** — a newtype whose
//! only exit takes the actor's viewer, or a composed entry point that performs
//! both passes itself. It is deliberately not discharged by a module that has
//! no caller at all, and it is deliberately not left unsaid.
//!
//! ## The marker in a selection statement is not decoration
//!
//! Each selection statement carries a `/* {VISIBILITY:… } */` marker even
//! though it is always called with a bypass viewer, for which
//! `Viewer::render_fragment` renders the empty string and binds nothing. Two
//! reasons, neither stylistic:
//!
//! 1. It is the honest spelling. `visibility_lint.rs` requires a viewer-taking
//!    repo function to spend its viewer, and the alternative —
//!    a `-- VISIBILITY-EXEMPT:` annotation — would be a *new* entry in
//!    `EXPECTED_EXEMPTIONS`, whose own failure message says "a new exemption on
//!    a READ path is almost certainly a leak being annotated rather than
//!    fixed". Splicing a bypass viewer is not an exemption and does not need
//!    one.
//! 2. It makes a mis-call fail CLOSED. If a future caller hands one of these a
//!    `Scoped` viewer, the predicate materialises and the selection
//!    *under*-selects — a visibly wrong plan — rather than quietly returning
//!    the whole corpus. [`PrivatizationRepository::select_closure`] additionally
//!    `debug_assert!`s the bypass shape so the mistake is loud in tests.
//!
//! ## Which connection calls the selection functions, and what is re-filtered
//!
//! Migration 080's header leaves two questions to the first caller by name.
//! Answered here rather than left to be inferred:
//!
//! 1. **Which connection.** The MAINTENANCE one. This is forced, not chosen:
//!    `Viewer::system` cannot be built without a `MaintenanceLease`, which only
//!    `ScopedPool::unscoped_for_maintenance` mints, and `EXECUTE` on both
//!    selection functions is granted to `epigraph_maintenance` alone (checked
//!    from `pg_proc.proacl`, not from the migration text). An app connection
//!    can neither mint the viewer nor call the functions.
//! 2. **Whether returned ids are re-filtered against the requester's viewer.**
//!    ASYMMETRICALLY, and that asymmetry is the whole design. **Counts are
//!    not** — re-filtering them would report a plan smaller than the one that
//!    will actually be applied, which is a wrong plan. **Ids and content are** —
//!    they only ever leave this module through [`Self::visible_previews`] and
//!    [`Self::visible_boundary_edges`], both of which take the actor's viewer.
//!
//! Note what the invoker bound does NOT buy here. Both functions are
//! `SECURITY INVOKER`, but `epigraph_bypass()` is true for
//! `epigraph_maintenance`, so on the only connection that can call them the
//! invoker bound admits every row. The unfiltered result is a property of the
//! caller's authority, not something the function restrains — which is why the
//! rendering split above is the control and the invoker mode is not.
//!
//! # Caps REFUSE; they do not truncate
//!
//! Migration 080's header defers two silent truncations to this layer by name,
//! and FINAL-PLAN §3.1 requires that exceeding a cap be "a 400, not a
//! truncation":
//!
//! * `epigraph_privatization_closure`'s `LIMIT p_node_cap` has no `ORDER BY`,
//!   so a truncated result is also a nondeterministic one. This module asks the
//!   function for `node_cap + 1` rows and refuses with
//!   [`SelectionRefusal::NodeCapExceeded`] when it gets them, so the cap is
//!   detected rather than absorbed.
//! * `epigraph_content_lineage_hull`'s `array_length(path,1) < 64` walk cap
//!   truncates a long `supersedes` chain with no signal. This module does not
//!   rely on that bound at all — see the next section.
//!
//! # The hull is iterated to a fixed point, which closes two inherited holes
//!
//! [`PrivatizationRepository::select_content_lineage_hull`] does not call the
//! SQL hull once and keep the answer. It re-seeds the function with everything
//! found so far and repeats until a round adds nothing. Two consequences, both
//! of which discharge obligations migration 080 assigned to this caller
//! explicitly:
//!
//! * The SQL hull expands `step_lineage_id` siblings in a **single
//!   non-recursive CTE** that is never fed back into its recursive `chain`
//!   term, so a sibling's own predecessors, successors and cousins are not
//!   walked. Re-seeding makes the sibling arm transitive at the repo layer
//!   without altering applied DDL.
//! * A `supersedes` chain longer than the SQL walk's 64-hop bound is completed
//!   across rounds instead of being cut, because each round starts from the
//!   frontier the previous one reached.
//!
//! Termination is monotone: the accumulated set only grows, is bounded by
//! `node_cap`, and the loop exits the first time a round contributes no new id.
//!
//! Rounds run in ascending depth bands so that
//! `privatization_plan_items.depth`'s documented rule — "hull members inherit
//! their anchor's depth" — resolves to the LOWEST anchor depth when a hull
//! member attaches to two anchors at different depths. That matches the
//! closure's own `MIN(lvl)` aggregate rather than inventing a second tiebreak.
//!
//! # The boundary survey is a `claim`-to-`claim` survey
//!
//! [`PrivatizationRepository::boundary_edge_counts`],
//! [`PrivatizationRepository::omitted_edge_types`] and
//! [`PrivatizationRepository::visible_boundary_edges`] all restrict to
//! `source_type = 'claim' AND target_type = 'claim'`. `edges` endpoints are
//! polymorphic, so an edge from a selected claim's evidence to an entity
//! outside the selection is a genuine straddling boundary that these three do
//! not report. That is a known INCOMPLETENESS of the numbers, recorded here so
//! a later slice does not serialise a subtotal into a field named `total`: the
//! honest field name for what this module computes is
//! `boundary_edges.claim_to_claim`.
//!
//! # Persistence, and what it is still not
//!
//! Migration **087** gives both plan tables their SELECT and INSERT policies, so
//! from this slice on the module DOES persist. [`UnfilteredSelection::freeze_into`]
//! materialises the frozen item set on the maintenance connection (087's INSERT
//! arm is `epigraph_bypass()` only), and
//! [`PrivatizationRepository::load_plan_conn`],
//! [`PrivatizationRepository::list_plans_conn`] and
//! [`PrivatizationRepository::load_plan_items_conn`] read it back through 087's
//! SELECT policies — which is why those three take a connection and **no**
//! `Viewer`: neither table has a `visibility` column, their tenancy IS the
//! policy, and a `Viewer` parameter they could not spend would be the annotated
//! fail-open `visibility_lint.rs::EXPECTED_EXEMPTIONS` exists to refuse. **They
//! must be given a STAMPED app connection.** On the maintenance connection
//! `epigraph_bypass()` is true, the policy admits every row, and the read
//! becomes the cross-tenant oracle §6.5.2 documents.
//!
//! Migration **088** adds the UPDATE policies — bypass-only on both `USING` and
//! `WITH CHECK` — and the two matching rows are deleted from
//! `rls_enforcement.rs::DELIBERATELY_UNCOVERED` in the same commit, because that
//! register is exact in both directions. DELETE stays uncovered on both tables
//! and stays registered: a plan is the record that a privatization was attempted
//! and is never deleted.
//!
//! So this module DOES now mutate `claims.visibility` and
//! `claims.owner_group_id` — see "Apply / revert" below. Everything above the
//! `APPLY / REVERT` banner is still read-only; everything below it runs on the
//! MAINTENANCE connection, is unreachable from the app role, and is NOT where
//! the authorization lives. FINAL-PLAN §6.5.5's re-validation in
//! `epigraph-jobs/src/privatization.rs` is.
//!
//! # The two passes are now distinguishable BY TYPE
//!
//! The module doc above used to end by owing a type-level split to "whichever
//! slice first gives this module a caller that reaches the wire". This is that
//! slice, and [`UnfilteredSelection`] is the discharge. It wraps the selection
//! pass's `Vec<SelectedClaim>` in a struct with a PRIVATE field, and every exit
//! that carries an entity id is one of exactly two shapes:
//!
//! * it takes the **actor's** `Viewer` ([`UnfilteredSelection::render_previews`],
//!   [`UnfilteredSelection::render_boundary_edges`],
//!   [`UnfilteredSelection::visible_count`]), or
//! * it writes into a FORCE-protected table and returns no id
//!   ([`UnfilteredSelection::freeze_into`]).
//!
//! Everything else it exposes is a COUNT. There is no `ids()` accessor and no
//! `Deref`, so a handler cannot obtain a bare `Uuid` from the selection pass at
//! all — which is the property the old `SelectedClaim`/`ItemPreview` pair could
//! not express, both being a `Uuid` the compiler could not tell apart.
//!
//! The remaining exits are [`UnfilteredSelection::into_selected`] and
//! [`UnfilteredSelection::from_selected`], and they exist because four
//! integration-test binaries in another crate exercise this module directly, so
//! Rust visibility cannot hold the line. The request path is held off them by a
//! SOURCE lint instead:
//! `crates/epigraph-db/tests/locked_decisions.rs::d4_the_request_path_reaches_privatization_only_through_the_composed_entry_point`
//! bans them, and the selection-pass entry points, from
//! `epigraph-api/src/routes/` and `epigraph-mcp/src/tools/` outright.

use sqlx::PgConnection;
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::claim::KeysetPosition;
use crate::repos::plan_kept_link::PlanKeptLink;
use crate::repos::seal_ledger;
use crate::visibility::Viewer;

/// Edge relationships that point at CONTAINERS rather than at restated content.
///
/// Migration 080's deferral list names these four and requires the caller to
/// refuse them: traversing `within_frame` from a claim reaches the frame, and
/// from the frame every other claim in it — which is a privatization of
/// everything that shares a container, not of the content the operator named.
/// Passing them to the SQL function is not an error there; this layer is the
/// gate.
pub const STRUCTURAL_EDGE_TYPES: &[&str] =
    &["within_frame", "scoped_by", "member_of", "perspective_of"];

/// Relationships that restate or decompose content, and so default to ON.
///
/// Privatizing a claim while leaving its decomposition public leaves the
/// content readable through the atoms.
pub const RESTATEMENT_EDGE_TYPES: &[&str] = &["decomposes_to", "derived_from"];

/// Which tier an edge relationship falls into (migration 080, deferral 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeTypeTier {
    /// Restates or decomposes content. Defaults on.
    Restatement,
    /// Asserts something ABOUT a claim without restating it (`supports`,
    /// `contradicts`, …). Defaults off: privatizing every claim that disagrees
    /// with a private one is not what the operator asked for.
    Epistemic,
    /// Points at a container. Always refused.
    Structural,
}

/// Classify a relationship, case-insensitively.
///
/// Case folding is mandatory rather than cosmetic: migration 011 documents
/// tens of thousands of rows carrying `DERIVED_FROM` alongside `derived_from`,
/// and a tier check that matched one spelling would let the other through.
#[must_use]
pub fn classify_edge_type(relationship: &str) -> EdgeTypeTier {
    let lowered = relationship.to_ascii_lowercase();
    if STRUCTURAL_EDGE_TYPES.contains(&lowered.as_str()) {
        EdgeTypeTier::Structural
    } else if RESTATEMENT_EDGE_TYPES.contains(&lowered.as_str()) {
        EdgeTypeTier::Restatement
    } else {
        EdgeTypeTier::Epistemic
    }
}

/// Direction of closure traversal, as `epigraph_privatization_closure` spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosureDirection {
    /// Follow `source_id -> target_id` only.
    Out,
    /// Follow `target_id -> source_id` only.
    In,
    /// Both.
    Both,
}

impl ClosureDirection {
    /// The literal the SQL function compares `p_direction` against.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ClosureDirection::Out => "out",
            ClosureDirection::In => "in",
            ClosureDirection::Both => "both",
        }
    }
}

/// A refusal the route layer turns into a 400.
///
/// These are CLIENT errors — the request names a traversal this system will not
/// perform, or one whose honest answer does not fit inside the caller's own
/// caps. They are deliberately not [`DbError`] variants: a truncated selection
/// is not a database fault, and collapsing it into `QueryFailed` would surface
/// as a 500 and lose the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectionRefusal {
    /// A structural edge type was requested. See [`STRUCTURAL_EDGE_TYPES`].
    #[error(
        "edge type '{relationship}' is structural and points at a container; \
         privatizing through it would select every entity sharing that container"
    )]
    StructuralEdgeType { relationship: String },

    /// The closure emitted more rows than `node_cap` allows.
    ///
    /// Reported rather than truncated: the SQL function's `LIMIT` carries no
    /// `ORDER BY`, so the rows that survive truncation are not merely a subset,
    /// they are an ARBITRARY subset that can differ between two runs of the
    /// same request.
    ///
    /// The comparison is against the function's own output cardinality, which
    /// includes ids that resolve to no live claim row. That is deliberate and
    /// fail-closed: an unresolved id still consumed a `LIMIT` slot, so it may
    /// have displaced a real one, and a caller cannot be told a selection is
    /// complete when we cannot show that it is.
    #[error(
        "selection exceeds node_cap {node_cap}; narrow the seeds, lower max_depth, \
         or raise the cap — a truncated selection is not a smaller privatization, \
         it is an incomplete one"
    )]
    NodeCapExceeded { node_cap: i32 },

    /// `node_cap` exceeds [`MAX_NODE_CAP`].
    ///
    /// Distinct from [`Self::NodeCapExceeded`], which is about a SELECTION that
    /// overflows the caller's own cap. This one is about the REQUEST asking for
    /// a cap larger than the system will honour, and FINAL-PLAN §3.1 requires it
    /// to be "a 400, not a truncation".
    #[error(
        "node_cap {requested} exceeds the system maximum of {maximum}; the ceiling is refused \
         rather than clamped, because a silently lowered cap produces a plan the operator did \
         not ask for and cannot tell apart from one that fits"
    )]
    NodeCapAboveSystemMaximum { requested: i32, maximum: i32 },

    /// `max_depth` exceeds [`MAX_TRAVERSAL_DEPTH`].
    #[error(
        "max_depth {requested} exceeds the system maximum of {maximum}; the ceiling is refused \
         rather than clamped, for the reason node_cap's is"
    )]
    DepthAboveSystemMaximum { requested: i32, maximum: i32 },

    /// No seeds were supplied.
    #[error("a privatization selection needs at least one seed")]
    NoSeeds,

    /// `max_depth` or `node_cap` was non-positive.
    #[error("{parameter} must be positive, got {value}")]
    NonPositiveBound { parameter: &'static str, value: i32 },

    /// A rendering-pass function was handed a bypass viewer.
    ///
    /// This is the one contract in this module that is checked at RUNTIME
    /// rather than by `debug_assert!`, because it is the only one whose
    /// fail-open direction is a disclosure rather than a wrong answer, and
    /// `debug_assertions` is off in a release profile.
    #[error(
        "the rendering pass carries the ACTOR's own authority and refuses a bypass viewer; \
         ids and content are the half of a preview that must be filtered"
    )]
    BypassViewerInRenderingPass,
}

/// Either a client-side refusal or a genuine database fault.
#[derive(Debug, thiserror::Error)]
pub enum SelectionError {
    /// The request is not one this system will answer. Maps to 400.
    #[error(transparent)]
    Refused(#[from] SelectionRefusal),
    /// The database failed. Maps to 500.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// One entity the selection would privatize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedClaim {
    /// The claim's id.
    pub claim_id: Uuid,
    /// Hops from the nearest seed. `0` = seed.
    pub depth: i32,
    /// Provenance: `seed`, `closure:<relationship>`, `hull:supersedes` or
    /// `hull:step_lineage`.
    pub via: String,
}

/// FINAL-PLAN §3.1's hard ceiling on `node_cap`.
///
/// A request naming a larger cap is refused with
/// [`SelectionRefusal::NodeCapAboveSystemMaximum`] — "a 400, not a truncation",
/// in the plan's own words. Enforced HERE rather than in the route so that every
/// caller of [`PrivatizationRepository::select_closure`] gets it, including the
/// MCP tools a later slice adds.
pub const MAX_NODE_CAP: i32 = 250_000;

/// FINAL-PLAN §3.1's hard ceiling on `max_depth`.
///
/// See [`MAX_NODE_CAP`] for why it lives at this layer.
pub const MAX_TRAVERSAL_DEPTH: i32 = 6;

/// The request shape for a closure traversal.
///
/// `max_depth` and `node_cap` are the CALLER's bounds. They are checked for
/// positivity AND against the two system ceilings [`MAX_NODE_CAP`] and
/// [`MAX_TRAVERSAL_DEPTH`]. Those ceilings answer a different question from
/// [`SelectionRefusal::NodeCapExceeded`], which is about the SELECTION exceeding
/// the cap the caller asked for; these are about the request asking for more
/// than the system will honour at all.
#[derive(Debug, Clone, Copy)]
pub struct ClosureRequest<'a> {
    /// Claim ids the operator named.
    pub seeds: &'a [Uuid],
    /// Relationships to traverse. Each is tier-checked before any SQL runs.
    pub edge_types: &'a [String],
    /// Traversal direction.
    pub direction: ClosureDirection,
    /// Maximum hops from a seed.
    pub max_depth: i32,
    /// Maximum total nodes. Exceeding it is a refusal, not a truncation.
    pub node_cap: i32,
}

/// A boundary edge: one endpoint inside the selection, one outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryEdgeCount {
    /// The relationship, lowercased.
    pub relationship: String,
    /// How many boundary edges carry it.
    pub count: i64,
}

/// An edge type that was NOT traversed but would have extended the selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmittedEdgeTypeWarning {
    /// The relationship, lowercased.
    pub relationship: String,
    /// How many additional claims one more hop along it would have added.
    pub would_add: i64,
}

/// A rendered item the actor is allowed to see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemPreview {
    /// The claim id. Present ONLY because the actor can read this claim.
    pub claim_id: Uuid,
    /// A short prefix of `content`.
    pub preview: String,
}

/// How many characters of `content` a preview carries.
pub const PREVIEW_CHARS: i32 = 120;

/// How many candidate ids [`UnfilteredSelection::render_previews`] draws before
/// it renders anything.
///
/// The sample the operator sees is at most twenty-five items, but the actor may
/// be unable to read most of a stratified draw, so the window is larger than the
/// sample. It is not unbounded: a selection may hold [`MAX_NODE_CAP`] items and
/// each rendered row carries [`PREVIEW_CHARS`] of content.
pub const SAMPLE_CANDIDATE_WINDOW: usize = 500;

/// The largest boundary-edge SAMPLE
/// [`PrivatizationRepository::visible_boundary_edges`] will return.
///
/// A sample exists so the operator can inspect a few straddling edges; the
/// decision-relevant number is the count. Without a ceiling a caller could ask
/// for the whole boundary and turn the sample into the survey.
pub const MAX_BOUNDARY_EDGE_SAMPLE: i64 = 1000;

/// The attempt budget ([`PrivatizationRepository::enqueue_job_conn`]'s
/// `max_attempts`, the row's `max_retries`) of a privatization apply, revert or
/// reseal job: ONE attempt, recovered by re-delivery, never by a retry ladder.
pub const PRIVATIZATION_JOB_ATTEMPTS: i32 = 1;

/// The attempt budget of the unseal's `embedding_generation` jobs: the first
/// attempt plus two retries for a transient provider error (a 429, a 503, a
/// timeout), each on a later drain run (backlog 1320b4e3). The handler is
/// idempotent. A permanent error fails the job at once:
/// `ConfigurableEmbeddingHandler` classifies a claim that is sealed, retired or
/// gone by the time it stores, empty text, a dimension mismatch and a payload
/// of another variant as permanent. Missing claim TEXT stays transient, because
/// the service also reports a failed read that way.
pub const EMBEDDING_RESTORE_JOB_ATTEMPTS: i32 = 3;

/// A persisted plan row, as migration 087's SELECT policy admits it.
///
/// `expires_at` is deliberately ABSENT: FINAL-PLAN §6.5.2 gives a preview a 4 h
/// TTL, migration 080 has no column for it, and 080 is applied and frozen. The
/// value is therefore derived by the serialising layer from `created_at`, and
/// naming it here as if it were stored would be the drift this series refuses.
///
/// # The apply-time columns are here, and they are the LIVE PROGRESS half
///
/// `approved_by`, `approved_at`, `dispatched_by`, `cursor_depth` and
/// `drift_ids` were absent while nothing could write them. They are added by the
/// slice that makes them move, which is what `F-PR18b-preview-schema-is-a-subset`
/// assigns here: §6.5.7 gives `GET /plans/:id` "preview + live progress", and
/// live progress IS the cursor and the per-item state.
///
/// `drift_ids` is exposed as a COUNT and not as the array. The ids are claim
/// ids that a reader of this row may not be entitled to read — administering a
/// plan's target group is not the same property as being able to read every
/// claim the drift rescan found — and this struct crosses no viewer.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PlanRow {
    /// The plan's id.
    pub id: Uuid,
    /// `draft`|`selecting`|`previewed`|… See 080's `pp_state_check`.
    pub state: String,
    /// `restrict` or `seal`.
    pub mode: String,
    /// The group the plan would move its items into.
    pub target_group_id: Uuid,
    /// BLAKE3 over the sorted `(kind, entity_id)` pairs; an apply must echo it.
    pub plan_digest: Option<Vec<u8>>,
    /// How many entities the frozen set holds.
    pub item_count: i32,
    /// How many distinct authors would lose access to their own claims.
    pub authors_losing_count: i32,
    /// Whether the author-loss acknowledgement has been given.
    pub acknowledge_author_loss: bool,
    /// `abort`|`skip`|`reassign`.
    pub on_conflict: String,
    /// Seal-mode plaintext padding bucket.
    pub pad_to: i32,
    /// The agent that created the plan.
    pub created_by: Uuid,
    /// The second instance admin that approved it, if any.
    pub approved_by: Option<Uuid>,
    /// When the approval was given.
    pub approved_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The agent whose `apply` flipped the plan to `applying`.
    pub dispatched_by: Option<Uuid>,
    /// The depth band the last committed batch reached. Apply walks deepest
    /// first, so this DESCENDS as the job progresses.
    pub cursor_depth: Option<i32>,
    /// How many restatement-tier drifts the post-apply rescan found. A COUNT;
    /// see the type's doc for why the ids do not travel on this struct.
    /// Meaningful only while [`Self::drift_unknown`] is `false`.
    pub drift_count: i64,
    /// The post-apply rescan did not complete, so whether anything restates the
    /// applied rows is not known. Read off the plan's [`DRIFT_UNKNOWN_ACTION`]
    /// audit row, which carries no entity and is therefore readable by exactly
    /// the readers the plan row itself admits.
    pub drift_unknown: bool,
    /// When the plan was created. The TTL is measured from here.
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// The columns of `privatization_plans` the projection above serves, spelled
/// once so `load_plan_conn`, `list_plans_conn` and the `FOR UPDATE` re-read
/// cannot drift apart.
///
/// `drift_ids` is projected as `cardinality(...)`, which is what makes the array
/// itself unable to leave the database through this struct.
const PLAN_ROW_COLUMNS: &str = "p.id, p.state, p.mode, p.target_group_id, p.plan_digest, \
     p.item_count, p.authors_losing_count, p.acknowledge_author_loss, \
     p.on_conflict, p.pad_to, p.created_by, p.approved_by, p.approved_at, \
     p.dispatched_by, p.cursor_depth, \
     cardinality(p.drift_ids)::bigint AS drift_count, \
     EXISTS (SELECT 1 FROM public.privatization_audit a \
              WHERE a.plan_id = p.id AND a.action = 'plan.drift_unknown') AS drift_unknown, \
     p.created_at";

/// The plan-level audit action recorded when an apply's drift rescan was refused
/// or faulted. Spelled again in [`PLAN_ROW_COLUMNS`], which must stay a literal.
pub const DRIFT_UNKNOWN_ACTION: &str = "plan.drift_unknown";

/// One row of a plan's frozen item set.
///
/// `entity_id` is present here because the row came off a connection 087's
/// policy already narrowed to a plan the caller administers. It is NOT yet
/// safe to serialise: administering the target group does not imply being able
/// to read every selected claim. See
/// [`PrivatizationRepository::load_plan_items_conn`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PlanItemRow {
    /// `claim` or `evidence`.
    pub kind: String,
    /// The selected entity.
    pub entity_id: Uuid,
    /// Hops from the nearest seed.
    pub depth: i32,
    /// Provenance, as [`SelectedClaim::via`] spells it.
    pub via: Option<String>,
    /// One of [`PLAN_ITEM_STATES`].
    pub state: String,
    /// Where the item stands in the plan's WHOLE frozen order, from 1. The
    /// page cursor; the same whatever filter the page was cut with.
    pub position: i64,
}

/// The kinds a plan item can have.
pub const PLAN_ITEM_KINDS: &[&str] = &["claim", "evidence"];

/// The states a plan item can be in (080's column comment; the column has no
/// CHECK).
pub const PLAN_ITEM_STATES: &[&str] = &["pending", "applied", "skipped", "failed", "reverted"];

/// Which of a plan's items a page serves. An absent field does not narrow.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlanItemFilter<'a> {
    /// Only items in this state, one of [`PLAN_ITEM_STATES`].
    pub state: Option<&'a str>,
    /// Only items of this kind, one of [`PLAN_ITEM_KINDS`].
    pub kind: Option<&'a str>,
    /// Only items exactly this many hops from their nearest seed.
    pub depth: Option<i32>,
}

/// One locked row of a plan's remaining work, as the apply/revert batch sees it.
///
/// Distinct from [`PlanItemRow`], which is the READ-surface projection and
/// carries `via` and `state` for rendering. This one carries the `before_*`
/// tenancy the revert restores and omits everything the batch does not need, so
/// a batch of 50 does not materialise 50 rendering strings.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PlanWorkItem {
    /// `claim` or `evidence`. Every item this build produces is a `claim`.
    pub kind: String,
    /// The selected entity.
    pub entity_id: Uuid,
    /// Hops from the nearest seed. The batch order's primary key.
    pub depth: i32,
    /// The visibility captured at freeze time; what a revert restores.
    pub before_visibility: String,
    /// The owning group captured at freeze time.
    pub before_owner_group_id: Uuid,
}

/// SQL: a CTE `acts`, one row per claim that a publish, a share or a take back
/// has named, out of the ids of the CTE `of`: the number and the time of the
/// newest act of any kind (`any_no`, `any_at`), of the newest take back
/// (`narrowed_no`, `narrowed_at`) and of the newest publish (`published_no`,
/// `published_at`, and `published_for`, the groups whose claims it published, as
/// the act recorded them). An act without a number (written before migration 547)
/// counts by its time alone.
///
/// The acts are read once per statement: no index leads from a claim to the
/// acts that name it, so a lookup per link reads all of them for every link.
fn acts_cte(of: &str) -> String {
    let newest = |name: &str, kind: &str| {
        format!(
            "max(t.no) FILTER (WHERE {kind}) AS {name}_no, \
             max(t.at) FILTER (WHERE {kind} AND t.no IS NULL) AS {name}_at"
        )
    };
    format!(
        "acts AS MATERIALIZED (
            SELECT t.id, {}, {}, {},
                   (array_agg(t.owners ORDER BY t.no DESC NULLS LAST, t.at DESC)
                        FILTER (WHERE t.event_type = 'claim.publicized'))[1] AS published_for
              FROM (SELECT named.id, v.event_type, v.created_at AS at,
                           v.details -> 'owner_group_ids' AS owners,
                           (v.details ->> 'audit_order')::bigint AS no
                      FROM public.security_events v
                     CROSS JOIN LATERAL jsonb_array_elements_text(
                           CASE jsonb_typeof(v.details -> 'claim_ids') WHEN 'array'
                                THEN v.details -> 'claim_ids' ELSE '[]'::jsonb END) AS named(id)
                     WHERE v.event_type IN ('claim.publicized', 'claim.shared_with_team',
                                            'claim.narrowed')
                       AND v.success
                       AND named.id IN (SELECT o.id::text FROM {of} o)) t
             GROUP BY t.id)",
        newest("any", "true"),
        newest("narrowed", "t.event_type = 'claim.narrowed'"),
        newest("published", "t.event_type = 'claim.publicized'"),
    )
}

/// SQL: `act`, a pair of columns of [`acts_cte`] (`k.any`), came after the
/// `privatization_audit` row `record`. Which of the two came last is told as
/// [`PrivatizationRepository::revertible_plan_items_conn`] says.
fn act_after(act: &str, record: &str) -> String {
    format!("COALESCE({act}_no > {record}.id OR {act}_at >= {record}.created_at, false)")
}

/// SQL: a plan that holds an end of a link owes it to the public. `a` is a record
/// the plan's apply made of the link, `m` the plan's move of the end, `m.side`
/// which end that is, `s` and `t` the [`acts_cte`] rows of the link's source and
/// target.
///
/// * The plan recorded the link as one to give back (`edge.apply`), and the
///   target has not been taken back since: its team then keeps the link private,
///   and its publish alone does not state it. A source taken back needs no
///   question here: only its team's own publish makes it public again, and that
///   is the second case.
/// * Or the other end was published since the plan's move, by the team that owns
///   the link: the team of its source, so for a published target only when that
///   is the same team (`target_owner` and `link_owner`, each as it is once no plan
///   holds that end) and the publish was for it. Such a publish makes the link
///   public when nothing holds its other end (`edges_tenancy_source_link_hold`,
///   migration 546), and here only the plan did. The link must be one the plan's
///   apply found, as any record of it says: one stated since was not there to be
///   published.
fn owed(target_owner: &str, link_owner: &str) -> String {
    format!(
        "((a.action = 'edge.apply' AND NOT {})
          OR (m.side = 'target' AND {})
          OR (m.side = 'source' AND {} AND {target_owner} = {link_owner}
              AND COALESCE(t.published_for @> to_jsonb({link_owner}::text), false)))",
        act_after("t.narrowed", "a"),
        act_after("s.published", "m"),
        act_after("t.published", "m"),
    )
}

/// SQL: `a` is a plan's move of a row that the plan has not reverted. The newest
/// such record, with no act since, is the decision the row stands on.
const UNREVERTED_MOVE: &str = "a.action IN ('item.apply', 'item.reassign')
    AND NOT EXISTS (
        SELECT 1 FROM public.privatization_audit r
         WHERE r.entity_id = a.entity_id AND r.kind = a.kind
           AND r.action = 'item.revert'
           AND r.plan_id = a.plan_id AND r.id > a.id)";

/// A link an apply batch may move, as it stood before
/// ([`PrivatizationRepository::record_public_links_conn`]).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PlanLink {
    /// The edge.
    pub edge_id: Uuid,
    /// The visibility it had.
    pub visibility: String,
    /// Whether the plan's revert gives it back: it was public, or another plan
    /// that holds its other end owes it.
    pub owed: bool,
}

/// What one apply batch did with each of its items
/// ([`PrivatizationRepository::restrict_plan_items_conn`]).
///
/// The lists are disjoint and together name every id the batch was given, so
/// the caller can give each item exactly one terminal state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanItemMoves {
    /// Rows this statement moved into the target group.
    pub moved: Vec<Uuid>,
    /// The links between claims and workflows that the move touches
    /// ([`PrivatizationRepository::record_public_links_conn`]).
    pub links: Vec<PlanLink>,
    /// The private links the move touches that belong to a group neither end was
    /// private to ([`PlanKeptLink::settle`]).
    pub kept: Vec<PlanKeptLink>,
    /// Rows that already stood in the target group.
    pub already_in_target: Vec<Uuid>,
    /// Rows whose visibility or owner is no longer the item's `before_*` pair,
    /// or that no longer exist.
    pub changed_since_preview: Vec<Uuid>,
    /// Conflicts ([`PrivatizationRepository::plan_conflicts_conn`]) the policy
    /// did not resolve, left with the group that owns them.
    pub conflicts_left: Vec<Uuid>,
    /// Conflicts moved into the target group under
    /// [`ConflictPolicy::ReassignAs`]. Disjoint from [`Self::moved`].
    pub reassigned: Vec<PlanConflict>,
}

/// What one revert batch did with each of its items
/// ([`PrivatizationRepository::revertible_plan_items_conn`]). The lists are
/// disjoint and together name every id the batch was given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanItemReverts {
    /// Rows whose newest tenancy decision is this plan's move: the ones a
    /// revert puts back.
    pub revertible: Vec<Uuid>,
    /// Rows that stand in the target group by a LATER decision than this
    /// plan's: another plan that moved them or found them there, or a
    /// publicize, share or narrow.
    pub decided_later: Vec<Uuid>,
    /// Rows that no longer stand in the target group, or no longer exist.
    pub left_target: Vec<Uuid>,
}

/// Why a plan left an item's row as it stood.
///
/// [`Self::text`] is what the item's `error` column holds and [`Self::key`] is
/// what a count of it is called, so a reader of the plan and a reader of the
/// job's output see the same reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SkipReason {
    /// Apply: the row already stood in the target group.
    AlreadyInTarget,
    /// Apply: the row's tenancy is no longer the one the preview froze.
    ChangedSincePreview,
    /// Apply: another group privately owns the row and `on_conflict` left it.
    OwnedByAnotherGroup,
    /// Revert: [`PlanItemReverts::decided_later`].
    DecidedLater,
    /// Revert: [`PlanItemReverts::left_target`].
    LeftTarget,
}

impl SkipReason {
    /// Every reason.
    pub const ALL: [Self; 5] = [
        Self::AlreadyInTarget,
        Self::ChangedSincePreview,
        Self::OwnedByAnotherGroup,
        Self::DecidedLater,
        Self::LeftTarget,
    ];

    /// The reason's name in a count.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::AlreadyInTarget => "already_in_target",
            Self::ChangedSincePreview => "changed_since_preview",
            Self::OwnedByAnotherGroup => "owned_by_another_group",
            Self::DecidedLater => "decided_later",
            Self::LeftTarget => "left_target",
        }
    }

    /// The item's `error` text.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::AlreadyInTarget => {
                "the row already carried this plan's tenancy; this plan changed nothing about it"
            }
            Self::ChangedSincePreview => {
                "the row's visibility or owner changed after the preview; this plan left it as it \
                 stands"
            }
            Self::OwnedByAnotherGroup => {
                "another group privately owns the row and on_conflict left it with that group"
            }
            Self::DecidedLater => {
                "a later decision than this plan's put the row where it stands, or relies on it \
                 being there; the revert left it there"
            }
            Self::LeftTarget => {
                "the row no longer stands in this plan's target group; the revert left it as it \
                 stands"
            }
        }
    }
}

/// The items a plan left as they stood
/// ([`PrivatizationRepository::skipped_item_counts_conn`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkippedItemCounts {
    /// [`SkipReason::key`] to a count. `other` is a text no reason has.
    pub by_reason: BTreeMap<String, i64>,
    /// How many of them are claims that are public now.
    pub still_public: i64,
}

/// One pending plan item that is private to a group other than the plan's
/// target, and still stands as the preview froze it.
///
/// Read on the maintenance connection, so it names rows the actor may not be
/// able to read. It carries no `Serialize`: what a response may say about it
/// comes from [`PrivatizationRepository::visible_conflicts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct PlanConflict {
    /// The claim.
    pub claim_id: Uuid,
    /// The group that owns it now.
    pub owner_group_id: Uuid,
}

/// A conflict the ACTOR can read, as the preview's `conflicts[]` renders it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct VisibleConflict {
    /// The claim.
    pub claim_id: Uuid,
    /// Its `visibility` now.
    pub current_visibility: String,
    /// The group that owns it now.
    pub current_owner_group_id: Uuid,
    /// That group's name, when the actor's session can read the group row.
    pub current_owner_display_name: Option<String>,
}

/// What an apply batch does with an item another group privately owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Leave it with its owner (`on_conflict` = `skip`, and `abort`, whose
    /// plan is refused before its first batch when it has any).
    Leave,
    /// Move it, when this agent is a live admin of the group that owns it
    /// (`on_conflict = 'reassign'`); otherwise leave it.
    ReassignAs(Uuid),
}

impl ConflictPolicy {
    /// The policy of a plan's `on_conflict` when `dispatcher` applies it.
    #[must_use]
    pub fn of(on_conflict: &str, dispatcher: Uuid) -> Self {
        if on_conflict == "reassign" {
            Self::ReassignAs(dispatcher)
        } else {
            Self::Leave
        }
    }
}

/// Whether a plan's conflicts let it be applied
/// ([`PrivatizationRepository::judge_conflicts_conn`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictVerdict {
    /// There is none, or `on_conflict` says what to do with each.
    Resolved,
    /// `on_conflict = 'abort'` and these exist.
    Abort(Vec<PlanConflict>),
    /// `on_conflict = 'reassign'` and the dispatcher is not a live admin of
    /// the groups that own these.
    NotAdministered(Vec<PlanConflict>),
}

/// SQL: does claim `c` already stand in the target group (`$2`)?
const ROW_IN_TARGET: &str = "(c.visibility = 'group' AND c.owner_group_id = $2)";

/// SQL: does claim `c` still carry item `i`'s frozen pre-image?
const ROW_AS_PREVIEWED: &str =
    "(c.visibility = i.before_visibility AND c.owner_group_id = i.before_owner_group_id)";

/// SQL: is claim `c` private? A private row outside the target group is
/// another group's, which is what makes an item a CONFLICT (FINAL-PLAN
/// §6.5.2). A public row is not one, whoever owns it: every reader has it.
const ROW_IS_PRIVATE: &str = "(c.visibility <> 'public')";

/// SQL: is claim `c` sealed, and would moving it to group `owner` with
/// `visibility` meet or carry evidence that is not?
///
/// The three arms are what migration 477's triggers refuse on such a move:
/// evidence the new group already holds; evidence that follows its claim
/// (`epigraph_propagate_tenancy`); and a writer's own evidence, which becomes
/// the claim's when the claim is not public.
fn sealed_with_plaintext_evidence(owner: &str, visibility: &str) -> String {
    format!(
        "(EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = c.id)
          AND EXISTS (
              SELECT 1 FROM public.evidence e
               WHERE e.claim_id = c.id
                 AND NOT EXISTS (SELECT 1 FROM public.evidence_encryption ee
                                  WHERE ee.evidence_id = e.id)
                 AND ((c.owner_group_id <> {owner} AND e.owner_group_id = {owner})
                      OR (NOT e.writer_owned
                          AND NOT EXISTS (SELECT 1 FROM public.evidence_visibility_pins vp
                                           WHERE vp.evidence_id = e.id)
                          AND (e.owner_group_id, e.visibility::text)
                              IS DISTINCT FROM ({owner}, {visibility}::text))
                      OR (e.writer_owned AND {visibility}::text <> 'public'))))"
    )
}

/// SQL: is claim `c` public, and owned by a group that is neither the target
/// (`$2`) nor one of the two that stand for nobody (the world's nil id and the
/// legacy seed group)? Not a conflict ([`ROW_IS_PRIVATE`]), so an apply moves
/// it under every `on_conflict`; the preview names it.
const ROW_PUBLIC_ELSEWHERE: &str = "(c.visibility = 'public' AND c.owner_group_id NOT IN (
    $2, '00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-00000000dead'))";

/// A `workflows` row an apply batch moved into the target group with its
/// plan, and the tenancy it had before
/// ([`PrivatizationRepository::restrict_plan_workflows_conn`]). The pre-image
/// is what [`PrivatizationRepository::record_workflow_moves_conn`] writes to
/// the plan's audit trail and what
/// [`PrivatizationRepository::restore_plan_workflows_conn`] puts back.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct WorkflowMove {
    /// The `workflows` row.
    pub workflow_id: Uuid,
    /// Its `visibility` before the move (always `public` today).
    pub before_visibility: String,
    /// Its `owner_group_id` before the move.
    pub before_owner_group_id: Uuid,
}

/// What [`PrivatizationRepository::recompute_boundary_meet_conn`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoundaryMeet {
    /// Edges whose `(visibility, owner_group_id, co_owner_group_id)` the
    /// statement changed.
    pub updated: u64,
    /// Edges with a recorded declaration (migration 260) that the statement
    /// kept OFF their endpoints' meet, or could not keep on their declaration
    /// (`unmet`), in edge-id order. Classified from the computed meet, not
    /// from what changed, so a re-run reports them again.
    pub held: Vec<HeldEdge>,
    /// The links a revert may make public because one of its plans owes them
    /// ([`PrivatizationRepository::give_back_boundary_meet_conn`]). Ids only, in id order.
    pub given: Vec<Uuid>,
}

/// One declared edge the re-meet treated as declared, not derived
/// ([`BoundaryMeet::held`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldEdge {
    /// The edge.
    pub edge_id: Uuid,
    /// The visibility the meet alone would have given it.
    pub meet_visibility: String,
    /// `true` when the declaration and the meet together name more groups
    /// than one owner plus one co-owner can express. Since migration 470 the
    /// edge is then HELD (co-owner the reserved memberless group; read by
    /// maintenance only) until its endpoints make room; before it, the
    /// endpoints' meet won. Recorded as `edge.unmet` for an operator.
    /// Reachable only in a stacked state (a second plan, or a sibling path
    /// that already re-tenanted an endpoint) or beside a co-owned declaration:
    /// one plan has one target group.
    pub unmet: bool,
}

/// A state transition [`PrivatizationRepository::transition_plan_conn`] performs.
///
/// An enum rather than four functions, so the guard conditions that make each
/// transition safe live in ONE statement each and next to each other. See that
/// function's doc for what is checked here and what is checked by 080's
/// `pp_four_eyes` CHECK and 081's approver guard.
#[derive(Debug, Clone, Copy)]
pub enum PlanTransition<'a> {
    /// The second instance admin approves. Refused unless the plan is
    /// `previewed` and carries no approver yet.
    Approve {
        /// The approving agent. Never `created_by` — `pp_four_eyes` is what
        /// makes that true rather than this type.
        approver: Uuid,
    },
    /// The operator applying a `seal` plan accepts that authors lose access to
    /// their own claims. Written before the dispatch, in its transaction, so
    /// the job reads the acknowledgement off the plan and a dispatch that
    /// fails records none.
    AcknowledgeAuthorLoss,
    /// The HTTP layer flips the plan into a running state and hands it to the
    /// queue. The cursor is cleared, because a re-dispatch restarts the walk
    /// from the item states rather than from a stale position.
    Dispatch {
        /// The agent whose `apply` or `revert` this is.
        dispatched_by: Uuid,
        /// `applying` or `reverting`.
        to_state: &'a str,
        /// The states this transition is legal from. A plan in any other state
        /// is untouched and the caller sees a zero row count.
        from_states: &'a [String],
    },
    /// The handler records the last committed batch's position.
    Cursor {
        /// `claim` or `evidence`.
        kind: &'a str,
        /// The depth band the batch ended in.
        depth: i32,
        /// The last entity in the batch's total order.
        id: Uuid,
    },
    /// The handler records the post-apply rescan's answer, and NOTHING else.
    ///
    /// Separate from [`Self::Finish`] on purpose. The rescan runs while the plan
    /// is still `applying`, and an arm that wrote `state` as well would have to
    /// name the state the plan is already in — which is an unconditional write
    /// of `applying` that would resurrect a plan an operator aborted a moment
    /// earlier.
    Drift {
        /// The restatement-tier ids the rescan found.
        ids: &'a [Uuid],
    },
    /// The handler records a terminal state.
    ///
    /// CONDITIONAL on the state it expects to find, for the same reason
    /// [`Self::Dispatch`] is: `POST …/abort` can commit between the last batch
    /// and this write, and a terminal state written over `failed` undoes the
    /// operator's decision one statement later.
    Finish {
        /// `applied`|`applied_with_drift`|`failed`|`reverted`.
        state: &'a str,
        /// The states this transition is legal from. An empty slice means
        /// unconditional, which is what `abort` itself uses.
        from_states: &'a [String],
    },
}

/// One PLAN-level `privatization_audit` row.
///
/// The item-level rows are written set-based by
/// [`PrivatizationRepository::record_item_audit_conn`], which reads the
/// before/after tenancy out of the database rather than taking it as an
/// argument; this shape is for the events that describe the PLAN — creation,
/// approval, dispatch, abort, drift — where there is no entity tenancy to
/// record.
#[derive(Debug, Clone, Copy)]
pub struct PlanAuditEntry<'a> {
    /// The plan this row describes.
    pub plan_id: Uuid,
    /// The agent the action is attributed to.
    pub actor_agent_id: Uuid,
    /// `plan.create`|`plan.approve`|`plan.dispatch`|`plan.abort`|`plan.drift`|
    /// `plan.drift_unknown`.
    pub action: &'a str,
    /// `claim` or `evidence` when the row is about one entity.
    pub kind: Option<&'a str>,
    /// The entity, for `plan.drift`.
    pub entity_id: Option<Uuid>,
    /// The digest the action was taken against.
    pub plan_digest: Option<&'a [u8]>,
    /// Matches `security_events.correlation_id` for the same request.
    pub correlation_id: Option<&'a str>,
}

/// Which way a per-item audit row is read off the two tables.
///
/// `privatization_plan_items.before_visibility` is written ONCE, by
/// [`UnfilteredSelection::freeze_into`], and nothing mutates it — it is the
/// pre-APPLY image for the whole life of the plan. So the same projection cannot
/// serve both directions: on revert it is the value the restore is writing, not
/// the value the row is coming from, and a row that recorded it in the `before`
/// column would say `public -> public` about an operation that went
/// `group -> public`. That is a wrong value on a shipped read surface —
/// `GET /admin/privatization/audit` serves both columns verbatim — and the audit
/// trail is what D4 leans on for after-the-fact accountability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemAuditDirection {
    /// Written AFTER the tenancy write. `before` is the frozen pre-apply pair,
    /// `after` is the row as it now stands.
    Apply,
    /// Written BEFORE the tenancy write. `before` is the row as it stands — the
    /// tenancy the apply gave it — and `after` is the frozen pre-apply pair the
    /// restore is about to write back.
    ///
    /// It carries the same stamp predicate as
    /// [`PrivatizationRepository::restore_claims_conn`], so the set of rows
    /// audited and the set of rows moved are the same set by construction rather
    /// than by the two statements happening to agree.
    Revert,
    /// For an item the plan passed over. `before` and `after` are both the row
    /// as it stands, because the plan changed neither.
    Skip,
}

/// One batch of per-item audit rows.
///
/// A struct rather than eight positional parameters, on the
/// [`PlanAuditEntry`] precedent: `plan_id`, `actor_agent_id` and
/// `target_group_id` are all `Uuid` and all three have been transposed at least
/// once in review.
#[derive(Debug, Clone, Copy)]
pub struct ItemAuditBatch<'a> {
    /// The plan whose items these are.
    pub plan_id: Uuid,
    /// The agent the batch is attributed to.
    pub actor_agent_id: Uuid,
    /// `item.apply`, `item.reassign`, `item.skip` or `item.revert`.
    pub action: &'a str,
    /// The entities in this batch.
    pub entity_ids: &'a [Uuid],
    /// Matches `security_events.correlation_id` for the dispatching request.
    pub correlation_id: Option<&'a str>,
    /// Which projection, and therefore which side of the tenancy write.
    pub direction: ItemAuditDirection,
    /// The plan's target group. Used by [`ItemAuditDirection::Revert`]'s stamp
    /// predicate; ignored on apply.
    pub target_group_id: Uuid,
}

/// Filters for `GET /admin/privatization/audit`.
///
/// There is deliberately no `actor_agent_id` filter and no free-text search: the
/// scoping that matters is migration 083's policy, and a filter the policy does
/// not narrow invites a caller to believe the absence of rows is an answer about
/// the corpus rather than about their own authority.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditQuery {
    /// Restrict to one plan.
    pub plan_id: Option<Uuid>,
    /// Restrict to one entity.
    pub entity_id: Option<Uuid>,
    /// Only rows at or after this instant.
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    /// Page size. The caller clamps.
    pub limit: i64,
}

/// One `privatization_audit` row, as 083's policy admits it.
///
/// `before_owner_group_id` / `after_owner_group_id` are NOT projected. They are
/// group ids rather than claim ids, so they are a smaller disclosure than
/// `entity_id`, but they are also not part of any acceptance clause and this
/// surface is the one §6.5.8 calls the most sensitive read in the system.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditRow {
    /// The audit row's own id.
    pub id: i64,
    /// The plan.
    pub plan_id: Uuid,
    /// Who did it.
    pub actor_agent_id: Uuid,
    /// What they did.
    pub action: String,
    /// `claim`|`evidence`, when the row is about one entity.
    pub kind: Option<String>,
    /// The entity. Present only where 083's policy admitted the entity arm.
    pub entity_id: Option<Uuid>,
    /// Tenancy before the action.
    pub before_visibility: Option<String>,
    /// Tenancy after the action.
    pub after_visibility: Option<String>,
    /// Matches the `security_events` row for the same request.
    pub correlation_id: Option<String>,
    /// When.
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Everything [`PrivatizationRepository::create_previewed_plan`] writes.
///
/// A struct rather than nine positional arguments because two of the three
/// `Uuid`s and two of the three `i32`s are transposable at a call site without
/// a type error.
#[derive(Debug, Clone, Copy)]
pub struct NewPlan<'a> {
    /// `restrict` or `seal`.
    pub mode: &'a str,
    /// The group the plan would move its items into.
    pub target_group_id: Uuid,
    /// The request body, stored verbatim so a re-preview is reproducible.
    pub selector: &'a serde_json::Value,
    /// `abort`|`skip`|`reassign`.
    pub on_conflict: &'a str,
    /// Seal-mode plaintext padding bucket.
    pub pad_to: i32,
    /// The authenticated instance admin.
    pub created_by: Uuid,
    /// BLAKE3 over the frozen set.
    pub plan_digest: &'a [u8],
    /// The frozen set's cardinality.
    pub item_count: i32,
    /// [`PrivatizationRepository::authors_losing_own_claims`]'s answer.
    pub authors_losing_count: i32,
}

// =========================================================================
// SEAL — the §6.5.4 trusted computing base, as data.
// =========================================================================

/// The sentinel `claims.content` carries once a claim is sealed.
///
/// # The id is written WITHOUT hyphens and behind an `x`, and both are measured
///
/// FINAL-PLAN §6.5.4 specifies `'[sealed:' || claims.id::text || ']'` and
/// requires `array_length(tsvector_to_array(content_tsv), 1) <= 2`. **Those two
/// requirements are incompatible as written.** Measured on this database over
/// 3,000 random uuids, the plan's literal spelling yields between FIVE and TEN
/// lexemes, because the default parser splits a hyphenated token into its parts
/// and keeps the whole as well — and the count VARIES WITH THE UUID, which is
/// the opposite of the constant lexical footprint the clause is asking for.
///
/// Stripping the hyphens gets it to two or three. Three, not two, whenever the
/// hex happens to start in a way the parser reads as a numeric prefix followed
/// by a word. Prefixing the hex with a literal `x` makes the whole thing one
/// unambiguous word token: measured **exactly 2 lexemes across 60,000 random
/// uuids**, and `length(content)` exactly 42 for every one of them.
///
/// So the sentinel is `[sealed:x<32 hex chars>]`. The `x` is not decoration; it
/// is what makes the token count a constant rather than a function of the id.
///
/// The suffix itself is not cosmetic. It is what makes the sentinel distinct
/// per claim, so `content_tsv`, `length(content)` and any hash taken over
/// `content` differ between two sealed claims whose plaintexts were identical.
///
/// Written as a SQL fragment rather than formatted in Rust because the seal
/// UPDATE is set-based over a batch: the sentinel has to be computed per row by
/// the statement, not supplied per row by the caller.
const SEAL_CONTENT_SENTINEL: &str = "'[sealed:x' || replace(c.id::text, '-', '') || ']'";

/// [`SEAL_CONTENT_SENTINEL`] for claim `claim_id`, formatted in Rust: the
/// `content` a sealed claim row carries. One rule in two languages; change
/// both together.
///
/// For a reader that cannot read the claim's `claim_encryption` row (077's
/// policy reads by membership of the sealing group), the sentinel is how it
/// tells a sealed row from a plain one (`verify_claim`, backlog 0a6ce179).
#[must_use]
pub fn seal_content_sentinel(claim_id: Uuid) -> String {
    format!("[sealed:x{}]", claim_id.simple())
}

/// [`SEAL_CONTENT_SENTINEL`] for `claim_versions`, which is keyed on its
/// parent claim so every version of one claim carries one sentinel.
const SEAL_VERSION_SENTINEL: &str = "'[sealed:x' || replace(v.claim_id::text, '-', '') || ']'";

/// The sentinel `evidence.raw_content` carries once its claim is sealed.
///
/// Not id-suffixed, and it does not need to be: `evidence` has no generated
/// tsvector, and its `content_hash` is replaced by the per-row
/// [`SEAL_EVIDENCE_DIGEST_SENTINEL`], so nothing keyed on the body needs the
/// sentinel to differ between rows. One fixed token is the smaller side
/// channel.
///
/// `pub(crate)` for `EvidenceRepository::update_raw_content`, which refuses to
/// rewrite a row holding it.
pub(crate) const SEAL_EVIDENCE_SENTINEL: &str = "[sealed]";

/// The `privatization_audit.action` of a claim opened by the first half of a
/// re-seal. A plain unseal writes `item.unseal`; the two differ because only
/// this one still owes a seal.
pub const RESEAL_OPEN_ACTION: &str = "item.reseal_open";

/// How long after it was made a plan can be applied, and a seal plan can seal.
/// DERIVED from `created_at`; migration 080 stores no `expires_at`.
pub const PLAN_TTL_HOURS: i64 = 4;

/// SQL: a re-seal opened the claim `claim` for the group that owns it and has
/// not sealed it again ([`PrivatizationRepository::left_open_by_reseal_conn`]'s
/// rule, for one claim).
fn open_for_reseal_sql(claim: &str) -> String {
    format!(
        "COALESCE(( \
             SELECT a.action = '{RESEAL_OPEN_ACTION}' AND s.state <> 'reverted' \
               FROM public.privatization_audit a \
               JOIN public.privatization_plans s ON s.id = a.plan_id \
               JOIN public.claims c ON c.id = a.entity_id \
              WHERE a.entity_id = {claim} \
                AND s.target_group_id = c.owner_group_id \
                AND a.action IN ('item.seal', 'item.unseal', '{RESEAL_OPEN_ACTION}') \
              ORDER BY a.id DESC \
              LIMIT 1), false)"
    )
}

/// SQL: until when an applied plan of the group that owns the claim `claim` may
/// still seal it, or NULL. The group has neither sealed nor opened the claim
/// since that plan was made: a claim unsealed for good after it is not held.
fn planned_seal_until_sql(claim: &str) -> String {
    format!(
        "(SELECT max(p.created_at) + make_interval(hours => {PLAN_TTL_HOURS}) \
            FROM public.privatization_plans p \
            JOIN public.privatization_plan_items i \
              ON i.plan_id = p.id AND i.kind = 'claim' AND i.entity_id = {claim} \
            JOIN public.claims c ON c.id = i.entity_id \
           WHERE p.mode = 'seal' \
             AND p.state IN ('applied', 'applied_with_drift') \
             AND p.created_at > now() - make_interval(hours => {PLAN_TTL_HOURS}) \
             AND p.target_group_id = c.owner_group_id \
             AND NOT EXISTS ( \
                 SELECT 1 \
                   FROM public.privatization_audit a \
                   JOIN public.privatization_plans s ON s.id = a.plan_id \
                  WHERE a.entity_id = {claim} \
                    AND s.target_group_id = p.target_group_id \
                    AND a.action IN ('item.seal', 'item.unseal', '{RESEAL_OPEN_ACTION}') \
                    AND a.created_at >= p.created_at))"
    )
}

/// SQL: is the claim `claim` (an id expression of the statement that splices
/// it) due to be sealed? Never NULL. A claim that IS sealed is
/// `claim_encryption`'s to say, not this one's.
///
/// Due to be sealed, for the group that owns the claim, is either of: a re-seal
/// opened it and has not sealed it again; or it is in an applied seal plan
/// younger than [`PLAN_TTL_HOURS`], which may still seal it. The API's
/// embedding jobs do not send its text; a back-fill to an outside provider sends
/// it only if an operator names the claim.
///
/// Run on a connection that reads every privatization row (the maintenance
/// login): under row security a hidden plan would not hold its claims.
#[must_use]
pub fn due_to_be_sealed_sql(claim: &str) -> String {
    format!(
        "({} OR {} IS NOT NULL)",
        open_for_reseal_sql(claim),
        planned_seal_until_sql(claim)
    )
}

/// SQL: when a claim that is due to be sealed ([`due_to_be_sealed_sql`]) stops
/// being so by itself, or NULL if only a seal, an unseal or a revert ends it.
#[must_use]
pub fn due_to_be_sealed_until_sql(claim: &str) -> String {
    format!(
        "CASE WHEN {} THEN NULL ELSE {} END",
        open_for_reseal_sql(claim),
        planned_seal_until_sql(claim)
    )
}

/// SQL: is the claim `claim` (an id expression, as for [`due_to_be_sealed_sql`])
/// sealed? Never NULL.
#[must_use]
pub fn claim_sealed_sql(claim: &str) -> String {
    format!("EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = {claim})")
}

/// SQL: does a seal keep the text of the claim `claim`, and of its evidence, from
/// the embedding provider? The claim is sealed ([`claim_sealed_sql`]), or due to
/// be ([`due_to_be_sealed_sql`]). Never NULL.
#[must_use]
pub fn seal_holds_text_sql(claim: &str) -> String {
    format!(
        "({} OR {})",
        claim_sealed_sql(claim),
        due_to_be_sealed_sql(claim)
    )
}

/// The `evidence.content_hash` a sealed row carries: SHA-256 of an id-derived
/// token, computed per row by the seal UPDATE (backlog 12b68201).
///
/// The original digest is BLAKE3 of the plaintext body (or a caller-supplied
/// digest of an external artefact), so leaving it on a sealed row lets anyone
/// who can read the row confirm a guessed body against it. The sentinel is a
/// function of the row id alone, so it says nothing about the body; it is 32
/// bytes (`evidence_content_hash_length`); and it differs per row, so two
/// sealed rows never look like duplicates of each other, nor of a later row
/// with the same body, to the evidence de-duplication
/// (`EvidenceRepository`, migration 171). The original digest travels in the
/// ciphertext under [`SEALED_EVIDENCE_CONTENT_HASH_KEY`] and unseal puts it
/// back.
///
/// A SQL fragment over the alias `e`, like [`SEAL_CONTENT_SENTINEL`]: the seal
/// UPDATE is set-based. Migration 171's backfill of rows sealed before the
/// sentinel writes the same expression.
const SEAL_EVIDENCE_DIGEST_SENTINEL: &str =
    "sha256(convert_to('[sealed:x' || replace(e.id::text, '-', '') || ']', 'UTF8'))";

/// The `security_events.event_type` of the record a seal writes of the themes
/// it took sealed members out of (backlog ab53f23d), in the seal's own
/// transaction and only when there is at least one.
///
/// # Why a record, and why not the theme row itself
///
/// A theme's `label` and `description` are a summary of what its members
/// said, written by `scripts/label_themes_llm.py` from member text. The seal
/// recomputes a theme's centroid and count without the sealed member (step 2b
/// of [`PrivatizationRepository::seal_claims_conn`]), but the label may still
/// summarise the sealed text. Clearing or flagging the label on the theme row
/// would itself tell every reader of the theme that one of its members was
/// just sealed, so the seal leaves `claim_themes` alone and records the ids
/// here instead; `label_themes_llm.py --relabel-sealed-since <ts>` reads them
/// on the maintenance connection and relabels exactly those themes from their
/// remaining public members.
///
/// # Who can read it
///
/// The maintenance session only (migration 445). Its RESTRICTIVE policy
/// `security_events_seal_themes_read` requires `epigraph_bypass()` for a row
/// of this type, on top of every permissive read arm, so an instance admin's
/// application session does not read it either, elevated or not. The seal
/// routes require an instance admin, so that covers the sealing actor's own
/// session. The row is also UNATTRIBUTED (`agent_id` NULL).
///
/// # Who can write it
///
/// The maintenance session, which the seal runs on, or a maintenance-owned
/// definer (445's `security_events_seal_themes_privileged`); an application
/// session's INSERT is refused `42501`.
///
/// # When it says it was written
///
/// `created_at` is the time of the INSERT, not the transaction's start (the
/// column default). The seal writes it while holding the privatization lock
/// ([`PRIVATIZATION_LOCK_KEY`], taken by
/// [`PrivatizationRepository::begin_batch_conn`]). The relabel script takes
/// the same lock, reads the clock, then reads the records: every seal that
/// held the lock before it has committed and is read, and every later one
/// stamps its record after that clock reading. So the reading is a cutoff the
/// next run can start from without missing a seal, as long as the server clock
/// does not step back in between. With the transaction's
/// start, a seal that began before the reading and committed after it was
/// missed by both runs.
pub const SEAL_THEMES_TOUCHED_EVENT: &str = "privatization.seal_themes_touched";

/// The `details` key of a [`SEAL_THEMES_TOUCHED_EVENT`] row: a JSON array of
/// theme ids (`claim_themes.id`).
pub const SEAL_TOUCHED_THEME_IDS_KEY: &str = "touched_theme_ids";

/// The text hashed into the one global privatization advisory lock
/// ([`PrivatizationRepository::begin_batch_conn`]). `label_themes_llm.py`
/// takes the same lock while it reads the seal records.
pub const PRIVATIZATION_LOCK_KEY: &str = "epigraph.privatization";

/// Which of a sealed claim's evidence rows the seal covers: those owned by the
/// claim's OWNER (operator ruling R-78). A SQL predicate over the aliases `e`
/// (evidence) and `c` (its claim).
///
/// An evidence row names one claim, but what it records can bear on others,
/// and a row another group holds on the claim is that group's: the seal leaves
/// it as it is (no ciphertext row, body and digest untouched), rather than
/// blanking it under the claim group's key.
///
/// Reach (operator ruling R-101): evidence rows are per claim, so a claim's
/// rows are its own copies. A restrict runs before the seal, and migration
/// 168's narrowing (`epigraph_propagate_tenancy`) moves the narrowing claim's
/// inherited rows and its writers' own (writer-owned) rows onto the claim's
/// group, so at seal time the rows this keeps out are the ones another group
/// holds through a visibility pin (operator `hide`, migration 110). The same
/// body on ANOTHER public claim is that claim's own row: neither the narrowing
/// nor the seal touches it, so public evidence supporting a public claim stays
/// public. Backlog c2fffbc9 (ruling R-102) later replaces the per-claim row
/// with a de-duplicated evidence node linked through the generic edges table.
///
/// The manifest ([`PrivatizationRepository::seal_manifest_page_conn`]), the
/// commit's TCB shape ([`PrivatizationRepository::seal_commit_rows_conn`]) and the
/// mutation ([`PrivatizationRepository::seal_claims_conn`]) all apply it, so the
/// set served, the set the commit must cover and the set sealed are one set.
pub(crate) const SEAL_EVIDENCE_OWNER_PREDICATE: &str = "e.owner_group_id = c.owner_group_id";

/// The key under which a seal manifest carries an evidence row's
/// `evidence.content_hash` (lowercase hex) inside that row's `properties`.
///
/// The seal replaces the column with [`SEAL_EVIDENCE_DIGEST_SENTINEL`], and a
/// body-less (external) row's digest was supplied by its writer, so the
/// server could not rebuild it on unseal: like
/// [`SEALED_EVIDENCE_SOURCE_URL_KEY`], it rides in the properties the client
/// encrypts, and unseal splits it back out into the column of a row restored
/// without a body. A row restored WITH a body gets BLAKE3 of that body
/// instead, whatever the carrier says.
pub const SEALED_EVIDENCE_CONTENT_HASH_KEY: &str = "$sealed_content_hash";

/// The key under which a seal manifest carries an evidence row's
/// `evidence.source_url` inside that row's `properties`.
///
/// `source_url` is plaintext the seal must not leave behind (backlog
/// 43ab8c73 made writers populate it; before that every writer bound NULL), and
/// `evidence_encryption` has no ciphertext column of its own for it. Folding
/// the URL into the properties payload the client already encrypts puts it in
/// the ciphertext with no wire or schema change: the seal then NULLs the
/// column, and unseal splits the key back out of the restored properties into
/// the column. A client that treats `properties` as an opaque JSON value (the
/// CLI does) round-trips it without knowing the key exists.
///
/// The leading `$` is a spelling no `EvidenceType` serialization emits, so the
/// key cannot collide with a real property.
pub const SEALED_EVIDENCE_SOURCE_URL_KEY: &str = "$sealed_source_url";

/// `properties` as the seal manifest serves it for one evidence row: the row's
/// own properties, plus its `source_url` under
/// [`SEALED_EVIDENCE_SOURCE_URL_KEY`] when the column holds one, and its
/// `content_hash` (hex) under [`SEALED_EVIDENCE_CONTENT_HASH_KEY`].
///
/// A non-object `properties` (the schema does not forbid one) is served
/// unchanged and neither column is folded, because there is no key to put them
/// under; the seal still NULLs the URL and replaces the digest, and unseal
/// then recomputes the digest from the restored body (a body-less row keeps
/// the sentinel). Every writer in this codebase stores an object.
#[must_use]
pub fn seal_manifest_evidence_properties(
    properties: &serde_json::Value,
    source_url: Option<&str>,
    content_hash: &[u8],
) -> serde_json::Value {
    let mut out = properties.clone();
    if let Some(map) = out.as_object_mut() {
        if let Some(url) = source_url {
            map.insert(
                SEALED_EVIDENCE_SOURCE_URL_KEY.to_string(),
                serde_json::Value::String(url.to_string()),
            );
        }
        map.insert(
            SEALED_EVIDENCE_CONTENT_HASH_KEY.to_string(),
            serde_json::Value::String(hex::encode(content_hash)),
        );
    }
    out
}

/// One evidence row's restored `properties`, split by
/// [`split_unsealed_evidence_properties`].
#[derive(Debug, Clone, PartialEq)]
pub struct UnsealedEvidenceProperties {
    /// The properties with both carrier keys removed.
    pub properties: serde_json::Value,
    /// The URL [`SEALED_EVIDENCE_SOURCE_URL_KEY`] carried, if any.
    pub source_url: Option<String>,
    /// The digest [`SEALED_EVIDENCE_CONTENT_HASH_KEY`] carried, if it was
    /// 64 hex characters. Anything else is dropped, as if absent.
    pub content_hash: Option<Vec<u8>>,
}

/// The inverse of [`seal_manifest_evidence_properties`]: the restored
/// properties with [`SEALED_EVIDENCE_SOURCE_URL_KEY`] and
/// [`SEALED_EVIDENCE_CONTENT_HASH_KEY`] removed, and what they carried.
#[must_use]
pub fn split_unsealed_evidence_properties(
    properties: &serde_json::Value,
) -> UnsealedEvidenceProperties {
    let mut out = properties.clone();
    let (source_url, content_hash) = match out.as_object_mut() {
        Some(map) => (
            map.remove(SEALED_EVIDENCE_SOURCE_URL_KEY)
                .and_then(|v| v.as_str().map(str::to_string)),
            map.remove(SEALED_EVIDENCE_CONTENT_HASH_KEY)
                .and_then(|v| v.as_str().and_then(|h| hex::decode(h).ok()))
                .filter(|bytes| bytes.len() == 32),
        ),
        None => (None, None),
    };
    UnsealedEvidenceProperties {
        properties: out,
        source_url,
        content_hash,
    }
}

/// `privacy_tier` on every encryption row.
///
/// `claim_encryption_privacy_tier_check` and
/// `evidence_encryption_privacy_tier_check` both pin the column to this single
/// value, so it is a constant rather than a parameter. **FINAL-PLAN §3's DDL
/// for `evidence_encryption` omits the column entirely**; the applied table has
/// it `NOT NULL`, and an INSERT written from the plan would fail at runtime.
const SEALED_PRIVACY_TIER: &str = "fully_private";

/// The `touched` CTE of
/// [`PrivatizationRepository::clusters_with_sealed_members_conn`] and its
/// DELETE twin, ONE text so the dry run and the delete cannot disagree: the
/// clusters with a sealed member. `$1` is a `uuid[]` narrowing the sealed
/// members looked at, or NULL for all.
const CLUSTERS_WITH_SEALED_MEMBERS: &str = "\
    WITH touched AS MATERIALIZED ( \
        SELECT DISTINCT m.cluster_run_id, m.cluster_id \
          FROM public.claim_clusters m \
          JOIN public.claim_encryption ce ON ce.claim_id = m.claim_id \
         WHERE $1::uuid[] IS NULL OR m.claim_id = ANY($1::uuid[]) \
    )";

/// The tables [`PrivatizationRepository::delete_clusters_with_sealed_members_conn`]
/// deletes from, whole clusters at a time: rows of claims that are not sealed
/// go too. Named in the seal preview (`routes::privatization::SEAL_DESTROYS`).
pub const SEAL_DELETE_CLUSTER_TABLES: &[&str] = &["cluster_centroids", "claim_clusters"];

/// One k-means cluster with a sealed member, and what is stored of it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SealedMemberCluster {
    /// The clustering run.
    pub cluster_run_id: Uuid,
    /// The cluster's id in that run.
    pub cluster_id: i32,
    /// Its `cluster_centroids` rows (one, or none).
    pub centroids: i64,
    /// Its `claim_clusters` rows: every member's, sealed or not.
    pub memberships: i64,
}

/// The condition of
/// [`PrivatizationRepository::centroids_above_their_members_conn`] and its DELETE
/// twin over `cluster_centroids cc`, ONE text so the dry run and the delete cannot
/// disagree.
const CENTROID_ABOVE_ITS_MEMBERS: &str = "\
    (SELECT count(*) FROM public.claim_clusters m \
      WHERE m.cluster_run_id = cc.cluster_run_id AND m.cluster_id = cc.cluster_id) \
    < GREATEST(cc.claim_count, 1)";

/// A stored k-means centroid that stands for more claims than its cluster has.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct CentroidAboveItsMembers {
    /// The clustering run.
    pub cluster_run_id: Uuid,
    /// The cluster's id in that run.
    pub cluster_id: i32,
    /// `cluster_centroids.claim_count`, as the last assignment of the run set it.
    pub claim_count: i32,
}

/// Derived tables whose rows are DELETED rather than encrypted on seal.
///
/// §6.5.4's argument for deleting rather than encrypting: these are *derived*,
/// re-derivable from the plaintext on unseal, and encrypting each would
/// multiply the key ceremony by a table shape apiece for no confidentiality
/// gain.
///
/// **`experiment_entity_mentions` is not in the plan's list and is in this
/// one.** It is the eighteenth claim-derived table in
/// `epigraph_propagate_tenancy`'s own `derived[]` array and it carries
/// `surface_form text NOT NULL` — the same column, on the same kind of row, as
/// `entity_mentions.surface_form`, which the plan does name. A seal that
/// emptied one and not the other would leave the extraction it exists to
/// destroy sitting one table over.
pub const SEAL_DELETE_TABLES: &[&str] = &[
    "triples",
    "entity_mentions",
    "experiment_entity_mentions",
    "reasoning_traces",
    "challenges",
    "experiment_triples",
    "claim_embeddings",
];

/// Tables keyed on an EVIDENCE row whose rows a seal deletes, for the evidence
/// rows it encrypts.
///
/// `evidence_embeddings` (migration 449) holds vectors computed from evidence
/// plaintext. Another group's evidence on the claim is not sealed
/// ([`SEAL_EVIDENCE_OWNER_PREDICATE`]) and keeps its vectors.
pub const SEAL_DELETE_EVIDENCE_TABLES: &[&str] = &["evidence_embeddings"];

/// The [`SEAL_DELETE_TABLES`] whose WRITER-OWNED rows a seal KEEPS.
///
/// Operator ruling R-5 (2026-10-25): an OUTSIDER's challenge (migration 168,
/// `challenges.writer_owned = true`) is not a derived extraction of the
/// claim's plaintext but the outsider's own objection, owned by the
/// outsider's group, so sealing the claim keeps it rather than deleting it.
/// It stays hidden from every session that cannot read the claim by 168's
/// `challenges_claim_readable` policy (and the repo's in-query claim
/// predicate). An insider's (inherited) challenge is still deleted, so
/// `challenges` stays in [`SEAL_DELETE_TABLES`].
pub const SEAL_KEEPS_WRITER_OWNED: &[&str] = &["challenges"];

/// One claim's plaintext trusted computing base, as the seal manifest serves it.
///
/// This is the only shape in the system that carries plaintext the requesting
/// principal may not otherwise be entitled to read (§6.5.6 step 1), which is
/// why it is a named type rather than an anonymous tuple: every field on it is
/// a disclosure, and adding one has to be a visible diff.
#[derive(Debug, Clone)]
pub struct SealManifestItem {
    /// The claim.
    pub claim_id: Uuid,
    /// `claims.content`.
    pub content: String,
    /// `claims.labels`.
    pub labels: Vec<String>,
    /// `claims.properties`, carrying the claim's provenance-ledger rows
    /// ([`crate::repos::seal_ledger`]).
    pub properties: serde_json::Value,
    /// Every `claim_versions` row for this claim.
    pub versions: Vec<SealManifestVersion>,
    /// Every `evidence` row for this claim that the claim's owner holds
    /// ([`SEAL_EVIDENCE_OWNER_PREDICATE`]).
    pub evidence: Vec<SealManifestEvidence>,
}

/// `(id, content, labels, properties)`: the claim half of a seal manifest item.
type SealManifestHead = (Uuid, String, Vec<String>, serde_json::Value);

/// One `claim_versions` row in a seal manifest.
#[derive(Debug, Clone)]
pub struct SealManifestVersion {
    /// `claim_versions.id`.
    pub id: Uuid,
    /// `claim_versions.content`.
    pub content: String,
}

/// One `evidence` row in a seal manifest.
#[derive(Debug, Clone)]
pub struct SealManifestEvidence {
    /// `evidence.id`.
    pub id: Uuid,
    /// `evidence.raw_content`, which is nullable in the schema.
    pub raw_content: Option<String>,
    /// `evidence.properties`.
    pub properties: serde_json::Value,
}

/// One claim's ciphertext, as the client returns it to seal-commit.
///
/// Every field is REQUIRED. §6.5.4's TCB is a set, and §6.5.6 says a commit
/// missing any member of it is refused rather than partially applied — a
/// half-sealed claim reports success while the plaintext is one `pg_dump`
/// away. The `Option`s that would let a caller omit a field are therefore
/// absent from the type, and the version/evidence completeness check that the
/// type cannot express is [`PrivatizationRepository::seal_commit_rows_conn`]'s.
#[derive(Debug, Clone)]
pub struct SealCommitItem {
    /// The claim.
    pub claim_id: Uuid,
    /// `EncryptedPayload::to_bytes()` of the padded `content`.
    pub content_ct: Vec<u8>,
    /// `EncryptedPayload::to_bytes()` of the padded `labels`.
    pub labels_ct: Vec<u8>,
    /// `EncryptedPayload::to_bytes()` of the padded `properties`.
    pub properties_ct: Vec<u8>,
    /// BLAKE3 over `content_ct`. Exactly 32 bytes, per
    /// `claims_content_hash_length`.
    pub content_hash: Vec<u8>,
    /// One entry per `claim_versions` row.
    pub versions: Vec<SealCommitVersion>,
    /// One entry per `evidence` row.
    pub evidence: Vec<SealCommitEvidence>,
}

/// One sealed `claim_versions` row.
#[derive(Debug, Clone)]
pub struct SealCommitVersion {
    /// `claim_versions.id`.
    pub id: Uuid,
    /// `EncryptedPayload::to_bytes()` of the padded version content.
    pub content_ct: Vec<u8>,
}

/// One sealed `evidence` row.
#[derive(Debug, Clone)]
pub struct SealCommitEvidence {
    /// `evidence.id`.
    pub id: Uuid,
    /// `EncryptedPayload::to_bytes()` of the padded `raw_content`.
    pub content_ct: Vec<u8>,
    /// `EncryptedPayload::to_bytes()` of the padded `properties`.
    pub properties_ct: Vec<u8>,
}

/// `(claim id, epoch, content, labels, properties)`: the claim half of an unseal
/// manifest item.
type UnsealManifestHead = (Uuid, i32, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

/// One claim's ciphertext, as the unseal manifest serves it.
#[derive(Debug, Clone)]
pub struct UnsealManifestItem {
    /// The claim.
    pub claim_id: Uuid,
    /// The epoch every ciphertext on this item is bound to.
    pub epoch: i32,
    /// `claim_encryption.encrypted_content`.
    pub content_ct: Vec<u8>,
    /// `claim_encryption.encrypted_labels`.
    pub labels_ct: Option<Vec<u8>>,
    /// `claim_encryption.encrypted_properties`.
    pub properties_ct: Option<Vec<u8>>,
    /// `claim_version_encryption` rows.
    pub versions: Vec<SealCommitVersion>,
    /// `evidence_encryption` rows.
    pub evidence: Vec<SealCommitEvidence>,
}

/// One claim's restored plaintext, as the client returns it to unseal-commit.
#[derive(Debug, Clone)]
pub struct UnsealCommitItem {
    /// The claim.
    pub claim_id: Uuid,
    /// The restored `claims.content`.
    pub content: String,
    /// The restored `claims.content_hash`. Exactly 32 bytes.
    pub content_hash: Vec<u8>,
    /// The restored `claims.labels`.
    pub labels: Vec<String>,
    /// The restored `claims.properties`, whole as the seal manifest served
    /// them: the ledger rows they carry are restored too.
    pub properties: serde_json::Value,
    /// The restored `claim_versions` rows.
    pub versions: Vec<UnsealCommitVersion>,
    /// The restored `evidence` rows.
    pub evidence: Vec<UnsealCommitEvidence>,
}

/// One restored `claim_versions` row.
#[derive(Debug, Clone)]
pub struct UnsealCommitVersion {
    /// `claim_versions.id`.
    pub id: Uuid,
    /// The restored content.
    pub content: String,
}

/// One restored `evidence` row.
#[derive(Debug, Clone)]
pub struct UnsealCommitEvidence {
    /// `evidence.id`.
    pub id: Uuid,
    /// The restored `raw_content`.
    pub raw_content: Option<String>,
    /// The restored `properties`.
    pub properties: serde_json::Value,
}

/// Read-only selection and rendering for D4 privatization.
pub struct PrivatizationRepository;

impl PrivatizationRepository {
    // =====================================================================
    // PASS 1 — SELECTION. Unfiltered, by design and by necessity.
    // =====================================================================

    /// Walk the closure from `seeds` along `edge_types`.
    ///
    /// Refuses structural edge types before opening a statement, and refuses
    /// rather than truncates when the result would exceed `node_cap`.
    ///
    /// # Authority
    ///
    /// `viewer` must be a BYPASS viewer, and that is all this function checks —
    /// with a `debug_assert!`, so it is loud in tests and absent from a release
    /// build. [`crate::visibility::SystemReason::PrivatizationSelection`] is the
    /// reason a caller should mint it with, but the reason is the caller's
    /// until there is a persisted plan to attribute it to, and nothing here
    /// requires it. The marker in the statement renders to nothing for a bypass
    /// viewer; a `Scoped` viewer would narrow the walk, which is wrong but
    /// fails closed.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal`] for a bad request; [`DbError`] for a query fault.
    pub async fn select_closure(
        conn: &mut PgConnection,
        viewer: &Viewer,
        request: ClosureRequest<'_>,
    ) -> Result<Vec<SelectedClaim>, SelectionError> {
        debug_assert!(
            viewer.is_bypass(),
            "privatization selection must run unfiltered; a Scoped viewer here \
             under-selects and produces a plan that misses the rows it exists to find"
        );

        if request.seeds.is_empty() {
            return Err(SelectionRefusal::NoSeeds.into());
        }
        if request.max_depth <= 0 {
            return Err(SelectionRefusal::NonPositiveBound {
                parameter: "max_depth",
                value: request.max_depth,
            }
            .into());
        }
        if request.node_cap <= 0 {
            return Err(SelectionRefusal::NonPositiveBound {
                parameter: "node_cap",
                value: request.node_cap,
            }
            .into());
        }
        // FINAL-PLAN §3.1's two system ceilings. Checked AFTER positivity so a
        // negative bound still reports the more specific refusal, and BEFORE any
        // statement opens: an over-large request is refused rather than
        // attempted and truncated.
        if request.max_depth > MAX_TRAVERSAL_DEPTH {
            return Err(SelectionRefusal::DepthAboveSystemMaximum {
                requested: request.max_depth,
                maximum: MAX_TRAVERSAL_DEPTH,
            }
            .into());
        }
        if request.node_cap > MAX_NODE_CAP {
            return Err(SelectionRefusal::NodeCapAboveSystemMaximum {
                requested: request.node_cap,
                maximum: MAX_NODE_CAP,
            }
            .into());
        }
        for relationship in request.edge_types {
            if classify_edge_type(relationship) == EdgeTypeTier::Structural {
                return Err(SelectionRefusal::StructuralEdgeType {
                    relationship: relationship.clone(),
                }
                .into());
            }
        }

        // ASK FOR ONE MORE ROW THAN THE CAP ALLOWS. The SQL function's LIMIT has
        // no ORDER BY, so it cannot tell us it truncated; the only way to learn
        // that the honest answer does not fit is to leave room for the evidence.
        let probe_cap = request.node_cap.saturating_add(1);

        // THE JOIN IS A **LEFT** JOIN, AND THAT IS THE OVERFLOW PROBE'S CORRECTNESS.
        //
        // The join to `claims` does two things. It carries the visibility
        // marker (the function returns bare uuids and offers nothing to filter
        // on), and it identifies any id that names no live claim row. The
        // function's non-recursive term echoes `unnest(p_seeds)` back
        // unfiltered, so a seed the operator typed wrong arrives here as a row;
        // without the join it would become a plan item for an entity that does
        // not exist, and an apply would carry a row it can never resolve. (The
        // TRAVERSED ids are a different matter — `trigger_validate_edge_refs`
        // refuses an edge naming a nonexistent claim and deleting a claim
        // cascades its edges away, both measured, so the reachable source of an
        // unresolvable id is the seed list.)
        //
        // An INNER join would do both of those and silently break the cap
        // probe. Every id the function emits consumes one `LIMIT p_node_cap`
        // slot whether or not it resolves; an inner join then removes the
        // unresolved ones from `rows.len()`, so a probe window that was full —
        // i.e. the function may have truncated real rows — comes back looking
        // like a selection that fits. A LEFT join keeps `rows.len()` equal to
        // the function's own output cardinality, which is the number the cap
        // must be compared against, and the unresolved rows are discarded in
        // Rust afterwards.
        //
        // The predicate rides in the `ON` clause rather than a `WHERE`, because
        // a `WHERE` on the right-hand table would turn the LEFT join back into
        // an inner one and undo the paragraph above.
        let sql = viewer.splice(
            r#"
            SELECT k.claim_id, k.depth, k.via, (c.id IS NOT NULL) AS live
              FROM public.epigraph_privatization_closure($1, $2, $3, $4, $5) k
              LEFT JOIN public.claims c
                     ON c.id = k.claim_id
                        /* {VISIBILITY:c} */
             ORDER BY k.depth, k.claim_id
            "#,
            6,
        );

        let mut query = sqlx::query_as::<_, (Uuid, i32, Option<String>, bool)>(&sql)
            .bind(request.seeds)
            .bind(request.edge_types)
            .bind(request.direction.as_str())
            .bind(request.max_depth)
            .bind(probe_cap);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        let rows = query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;

        // Measured on the FUNCTION's cardinality, before the unresolved rows
        // are dropped. A refusal here is fail-closed rather than exact: when
        // the probe window is full we cannot tell a selection that genuinely
        // overflows from one padded by ids that resolve to nothing, and in
        // both cases we cannot prove the function did not truncate.
        if i64::try_from(rows.len()).unwrap_or(i64::MAX) > i64::from(request.node_cap) {
            return Err(SelectionRefusal::NodeCapExceeded {
                node_cap: request.node_cap,
            }
            .into());
        }

        Ok(rows
            .into_iter()
            .filter(|(_, _, _, live)| *live)
            .map(|(claim_id, depth, via, _)| SelectedClaim {
                claim_id,
                depth,
                via: via.unwrap_or_else(|| "seed".to_string()),
            })
            .collect())
    }

    /// Expand `anchors` by the mandatory content-lineage hull, to a FIXED POINT.
    ///
    /// See the module doc: one call to `epigraph_content_lineage_hull` leaves
    /// the `step_lineage_id` sibling arm one hop deep and cuts a `supersedes`
    /// chain at 64 hops. Re-seeding until a round adds nothing closes both.
    ///
    /// Anchors are processed in ascending depth bands, so a hull member reached
    /// from two anchors takes the lower depth.
    ///
    /// The returned vector contains the anchors themselves plus everything the
    /// hull added, sorted by `(depth, claim_id)`.
    ///
    /// # Authority
    ///
    /// Unfiltered, exactly as [`Self::select_closure`]: a hull narrowed to what
    /// the actor can read would leave a public successor pointing at a
    /// privatized predecessor, which is the existence oracle the hull exists to
    /// prevent.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal::NodeCapExceeded`] when the closed hull is larger
    /// than `node_cap`; [`DbError`] for a query fault.
    pub async fn select_content_lineage_hull(
        conn: &mut PgConnection,
        viewer: &Viewer,
        anchors: &[SelectedClaim],
        node_cap: i32,
    ) -> Result<Vec<SelectedClaim>, SelectionError> {
        debug_assert!(
            viewer.is_bypass(),
            "the content-lineage hull must run unfiltered; a filtered hull leaves a \
             public successor pointing at a privatized predecessor"
        );

        if node_cap <= 0 {
            return Err(SelectionRefusal::NonPositiveBound {
                parameter: "node_cap",
                value: node_cap,
            }
            .into());
        }

        // id -> (depth, via). First writer wins, which is what makes the
        // ascending-band loop below resolve ties to the lowest anchor depth.
        let mut selected: BTreeMap<Uuid, (i32, String)> = BTreeMap::new();
        for anchor in anchors {
            selected
                .entry(anchor.claim_id)
                .or_insert_with(|| (anchor.depth, anchor.via.clone()));
        }

        // THE CAP IS CHECKED BEFORE THE LOOP AS WELL AS INSIDE IT. The in-loop
        // check only fires on a round that ADDED something, so a call whose
        // anchors already exceed `node_cap` and whose hull grows by nothing
        // would otherwise return `Ok` with more items than the cap allows —
        // which is not what `# Errors` promises. Unreachable through
        // `select_closure`, which caps first; reachable for any other caller.
        if i64::try_from(selected.len()).unwrap_or(i64::MAX) > i64::from(node_cap) {
            return Err(SelectionRefusal::NodeCapExceeded { node_cap }.into());
        }

        let mut bands: Vec<i32> = anchors.iter().map(|a| a.depth).collect();
        bands.sort_unstable();
        bands.dedup();

        for band in bands {
            // Everything at this depth or shallower is a legitimate anchor for
            // this band; starting from the whole prefix rather than the exact
            // band lets a chain that leaves and re-enters the band close.
            let mut frontier: Vec<Uuid> = selected
                .iter()
                .filter(|(_, (depth, _))| *depth <= band)
                .map(|(id, _)| *id)
                .collect();

            loop {
                let discovered = Self::hull_round(conn, viewer, &frontier).await?;
                let mut added = Vec::new();
                for (claim_id, via) in discovered {
                    // Vacant-only: an id already present keeps the depth and the
                    // provenance the first (shallowest) band gave it. Every round
                    // re-seeds the function with ids it already knows, and the
                    // function labels every seed it is handed `seed`, so an
                    // unconditional insert would relabel a closure-reached claim
                    // as a seed and contradict `depth`'s own `0 = seed` rule.
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        selected.entry(claim_id)
                    {
                        slot.insert((band, via));
                        added.push(claim_id);
                    }
                }
                if added.is_empty() {
                    break;
                }
                if i64::try_from(selected.len()).unwrap_or(i64::MAX) > i64::from(node_cap) {
                    return Err(SelectionRefusal::NodeCapExceeded { node_cap }.into());
                }
                frontier.extend(added);
            }
        }

        let mut out: Vec<SelectedClaim> = selected
            .into_iter()
            .map(|(claim_id, (depth, via))| SelectedClaim {
                claim_id,
                depth,
                via,
            })
            .collect();
        out.sort_by(|a, b| a.depth.cmp(&b.depth).then(a.claim_id.cmp(&b.claim_id)));
        Ok(out)
    }

    /// One call to the SQL hull. Returns `(claim_id, via)` for everything it
    /// reaches, including the seeds it was given (labelled `seed`).
    async fn hull_round(
        conn: &mut PgConnection,
        viewer: &Viewer,
        seeds: &[Uuid],
    ) -> Result<Vec<(Uuid, String)>, DbError> {
        if seeds.is_empty() {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            r#"
            SELECT h.claim_id, h.via
              FROM public.epigraph_content_lineage_hull($1) h
              JOIN public.claims c ON c.id = h.claim_id
             WHERE true
               /* {VISIBILITY:c} */
            "#,
            2,
        );
        let mut query = sqlx::query_as::<_, (Uuid, Option<String>)>(&sql).bind(seeds);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        let rows = query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        Ok(rows
            .into_iter()
            .map(|(claim_id, via)| (claim_id, via.unwrap_or_else(|| "seed".to_string())))
            .collect())
    }

    /// Count edges with exactly ONE endpoint in the selection, by relationship.
    ///
    /// These are the edges a privatization would leave straddling a tenancy
    /// boundary. The result is a COUNT and carries no edge ids, so it is safe
    /// to show to any authorized caller regardless of what they can read —
    /// which is why it runs unfiltered.
    ///
    /// # What it does not count
    ///
    /// `claim`-to-`claim` edges only. `edges` endpoints are polymorphic, so an
    /// edge with a non-claim endpoint — evidence, a frame, a perspective — is
    /// outside this survey even when it genuinely straddles the boundary. The
    /// number is a subtotal and a caller must name it as one.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn boundary_edge_counts(
        conn: &mut PgConnection,
        viewer: &Viewer,
        selected: &[Uuid],
    ) -> Result<Vec<BoundaryEdgeCount>, DbError> {
        debug_assert!(
            viewer.is_bypass(),
            "the boundary survey must run unfiltered or it undercounts the edges it exists to report"
        );
        if selected.is_empty() {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            r#"
            SELECT lower(e.relationship::text) AS relationship, count(*) AS n
              FROM public.edges e
             WHERE e.source_type = 'claim' AND e.target_type = 'claim'
               AND (e.source_id = ANY($1)) <> (e.target_id = ANY($1))
               /* {EDGE_VISIBILITY:e} */
             GROUP BY lower(e.relationship::text)
             ORDER BY lower(e.relationship::text)
            "#,
            2,
        );
        let mut query = sqlx::query_as::<_, (String, i64)>(&sql).bind(selected);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        let rows = query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        Ok(rows
            .into_iter()
            .map(|(relationship, count)| BoundaryEdgeCount {
                relationship,
                count,
            })
            .collect())
    }

    /// How many distinct authors would lose read access to their OWN claims.
    ///
    /// An author loses access when a claim they wrote moves into a group they
    /// are not a live member of, by migration 273's roster: a stored membership
    /// that has lapsed reads nothing. This drives the dual-control acknowledgement
    /// (`privatization_plans.acknowledge_author_loss`), so it must count every
    /// affected author and not merely the ones the actor can see.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn authors_losing_own_claims(
        conn: &mut PgConnection,
        viewer: &Viewer,
        selected: &[Uuid],
        target_group_id: Uuid,
    ) -> Result<i64, DbError> {
        debug_assert!(
            viewer.is_bypass(),
            "the author-loss count drives dual control and must be complete"
        );
        if selected.is_empty() {
            return Ok(0);
        }
        let sql = viewer.splice(
            r#"
            SELECT count(DISTINCT c.agent_id)
              FROM public.claims c
             WHERE c.id = ANY($1)
               AND NOT EXISTS (
                     SELECT 1 FROM public.epigraph_group_live_roster($2) r
                      WHERE r.agent_id = c.agent_id)
               /* {VISIBILITY:c} */
            "#,
            3,
        );
        let mut query = sqlx::query_scalar::<_, i64>(&sql)
            .bind(selected)
            .bind(target_group_id);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        query
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// How many of `candidates` name a live claim, counted WITHOUT the actor's
    /// authority.
    ///
    /// This is the denominator `not_visible_to_actor` is computed against:
    /// the caller subtracts [`Self::visible_previews`]'s length from it and
    /// reports the difference as a number. Deliberately the same table and the
    /// same candidate set as the rendering pass, differing only in authority,
    /// so the subtraction compares like with like.
    ///
    /// **There is no such caller in this crate.** The subtraction is performed
    /// only in `privatization_authz.rs`, which proves the two passes disagree
    /// in the required direction; the field itself is produced by whichever
    /// slice assembles a preview object. This module supplies the two halves,
    /// not the assembled answer.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn count_selected(
        conn: &mut PgConnection,
        viewer: &Viewer,
        candidates: &[Uuid],
    ) -> Result<i64, DbError> {
        debug_assert!(
            viewer.is_bypass(),
            "the item count is the denominator of not_visible_to_actor; counting it under the \
             actor's authority would report a plan smaller than the one that will be applied"
        );
        if candidates.is_empty() {
            return Ok(0);
        }
        let sql = viewer.splice(
            r#"
            SELECT count(*)
              FROM public.claims c
             WHERE c.id = ANY($1)
               /* {VISIBILITY:c} */
            "#,
            2,
        );
        let mut query = sqlx::query_scalar::<_, i64>(&sql).bind(candidates);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        query
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// Which NOT-traversed relationships would have extended the selection.
    ///
    /// Computed by looking one hop out from the selection along every
    /// relationship the request did **not** name, and counting the claims that
    /// would have been added. This is the acceptance clause's "omitted-edge-type
    /// warning": an operator who privatizes along `derived_from` alone should be
    /// told that 40 claims hang off `decomposes_to`, not discover it afterwards.
    ///
    /// Structural types are excluded from the warning: they are refused as
    /// traversals, so reporting them as a missed opportunity would invite the
    /// one request this layer will not answer.
    ///
    /// # Two deliberate deviations, both fail-loud rather than fail-quiet
    ///
    /// * FINAL-PLAN §6.5.2 restricts this warning to the RESTATEMENT tier.
    ///   This implementation reports every non-structural, non-traversed
    ///   relationship, so the epistemic tier (`supports`, `contradicts`, …)
    ///   appears too. It over-reports rather than under-reports, and the
    ///   operator-facing decision is "should I have traversed this?", which is
    ///   a real question for an epistemic type even though the default is off.
    ///   A caller that wants the plan's narrower list can filter on
    ///   [`classify_edge_type`].
    /// * Like [`Self::boundary_edge_counts`], this is a `claim`-to-`claim`
    ///   survey; non-claim endpoints are not reported.
    ///
    /// `would_add` counts DISTINCT far endpoints that resolve to a live claim
    /// row, which is the same population [`Self::select_closure`] would
    /// actually add. Today the join to `claims` cannot change the number —
    /// `trigger_validate_edge_refs` refuses an edge naming a nonexistent claim
    /// and deleting a claim cascades its edges away — so it buys agreement
    /// rather than a correction: the two functions mean the same thing by "an
    /// id", and a later change to either guard cannot make them disagree
    /// silently.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn omitted_edge_types(
        conn: &mut PgConnection,
        viewer: &Viewer,
        selected: &[Uuid],
        traversed: &[String],
    ) -> Result<Vec<OmittedEdgeTypeWarning>, DbError> {
        debug_assert!(
            viewer.is_bypass(),
            "the omitted-edge-type warning must be complete to be worth showing"
        );
        if selected.is_empty() {
            return Ok(Vec::new());
        }
        let traversed_lower: Vec<String> =
            traversed.iter().map(|t| t.to_ascii_lowercase()).collect();
        let structural: Vec<String> = STRUCTURAL_EDGE_TYPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        let sql = viewer.splice(
            r#"
            SELECT lower(e.relationship::text) AS relationship,
                   count(DISTINCT oc.id) AS n
              FROM public.edges e
              JOIN public.claims oc
                ON oc.id = CASE WHEN e.source_id = ANY($1)
                                THEN e.target_id ELSE e.source_id END
                   /* {VISIBILITY:oc} */
             WHERE e.source_type = 'claim' AND e.target_type = 'claim'
               AND (e.source_id = ANY($1)) <> (e.target_id = ANY($1))
               AND NOT (lower(e.relationship::text) = ANY($2))
               AND NOT (lower(e.relationship::text) = ANY($3))
               /* {EDGE_VISIBILITY:e} */
             GROUP BY lower(e.relationship::text)
             ORDER BY lower(e.relationship::text)
            "#,
            4,
        );
        let mut query = sqlx::query_as::<_, (String, i64)>(&sql)
            .bind(selected)
            .bind(&traversed_lower)
            .bind(&structural);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        let rows = query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        Ok(rows
            .into_iter()
            .map(|(relationship, would_add)| OmittedEdgeTypeWarning {
                relationship,
                would_add,
            })
            .collect())
    }

    // =====================================================================
    // PASS 2 — RENDERING. The actor's own authority, and nothing wider.
    // =====================================================================

    /// The subset of `candidates` the ACTOR may read, with a short content
    /// preview.
    ///
    /// This is the only function in this module that returns claim CONTENT, and
    /// the only one whose `viewer` is expected to be `Scoped`. An id absent
    /// from the result is an id the actor may not learn: the caller reports the
    /// difference as a count (`not_visible_to_actor`) and never as a list, a
    /// placeholder or a redaction sentinel.
    ///
    /// # Authority
    ///
    /// `viewer` must be `Scoped`, and that is a RUNTIME refusal
    /// ([`SelectionRefusal::BypassViewerInRenderingPass`]) rather than a
    /// `debug_assert!`. The selection side asserts, because its fail-open is a
    /// visibly wrong plan; this side refuses, because `debug_assertions` is off
    /// in a release profile and an assert that is not compiled is not a control
    /// on the one path where a fail-open cannot be taken back.
    ///
    /// # Which connection
    ///
    /// Either an app connection or the maintenance one. On an app connection
    /// the RLS policy is a second, independent filter; on the maintenance
    /// connection `epigraph_bypass()` is true and the spliced predicate is the
    /// ONLY control. The predicate alone is sufficient — it is written to match
    /// the trailing disjuncts of migration 077's `claims_tenancy` `USING`
    /// clause, so it is never weaker — but a caller that already holds the
    /// maintenance connection from the selection pass is choosing the
    /// single-control configuration and should know it.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal::BypassViewerInRenderingPass`] for a bypass viewer;
    /// [`DbError`] for a query fault.
    pub async fn visible_previews(
        conn: &mut PgConnection,
        viewer: &Viewer,
        candidates: &[Uuid],
    ) -> Result<Vec<ItemPreview>, SelectionError> {
        if viewer.is_bypass() {
            return Err(SelectionRefusal::BypassViewerInRenderingPass.into());
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            r#"
            SELECT c.id, left(c.content, $2) AS preview
              FROM public.claims c
             WHERE c.id = ANY($1)
               /* {VISIBILITY:c} */
             ORDER BY c.id
            "#,
            3,
        );
        let mut query = sqlx::query_as::<_, (Uuid, String)>(&sql)
            .bind(candidates)
            .bind(PREVIEW_CHARS);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        let rows = query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        Ok(rows
            .into_iter()
            .map(|(claim_id, preview)| ItemPreview { claim_id, preview })
            .collect())
    }

    /// How many of `candidates` the ACTOR can read.
    ///
    /// The rendering-pass twin of [`Self::count_selected`]: same table, same
    /// candidate set, differing only in authority. The preview reports the
    /// DIFFERENCE between the two as `not_visible_to_actor` — a count, with no
    /// ids and no content (sec F7).
    ///
    /// It returns no ids at all, so nothing here needs a limit; the refusal on a
    /// bypass viewer is kept anyway, because a bypass viewer would make this
    /// equal to [`Self::count_selected`] and the reported difference would be a
    /// flat zero — a preview that claimed the actor could read everything.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal::BypassViewerInRenderingPass`] for a bypass viewer;
    /// [`DbError`] for a query fault.
    pub async fn count_visible(
        conn: &mut PgConnection,
        viewer: &Viewer,
        candidates: &[Uuid],
    ) -> Result<i64, SelectionError> {
        if viewer.is_bypass() {
            return Err(SelectionRefusal::BypassViewerInRenderingPass.into());
        }
        if candidates.is_empty() {
            return Ok(0);
        }
        let sql = viewer.splice(
            r#"
            SELECT count(*)
              FROM public.claims c
             WHERE c.id = ANY($1)
               /* {VISIBILITY:c} */
            "#,
            2,
        );
        let mut query = sqlx::query_scalar::<_, i64>(&sql).bind(candidates);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        query
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| SelectionError::Db(DbError::QueryFailed { source }))
    }

    /// The boundary edge IDS the actor may read.
    ///
    /// The counterpart to [`Self::boundary_edge_counts`]: that one counts every
    /// boundary edge, this one names only the edges the actor's own viewer
    /// admits. `edges` has TWO owning groups since migration 072, so this read
    /// carries the `EDGE_VISIBILITY` marker — the single-owner spelling would
    /// satisfy every lint and still show a cross-group edge to a principal in
    /// only one of its two owning groups.
    ///
    /// Like [`Self::boundary_edge_counts`], this surveys `claim`-to-`claim`
    /// edges only; see that function's doc for what that excludes.
    ///
    /// # Authority and bounds
    ///
    /// `viewer` must be `Scoped`, refused at RUNTIME for the reason
    /// [`Self::visible_previews`] gives. `limit` is a SAMPLE bound, not a cap
    /// in the module-header sense: a non-positive `limit` means "no sample" and
    /// yields an empty vector rather than being rounded up to one id, and the
    /// upper bound of 1000 exists so a caller cannot turn a sample into the
    /// whole boundary by asking for a large number.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal::BypassViewerInRenderingPass`] for a bypass viewer;
    /// [`DbError`] for a query fault.
    pub async fn visible_boundary_edges(
        conn: &mut PgConnection,
        viewer: &Viewer,
        selected: &[Uuid],
        limit: i64,
    ) -> Result<Vec<Uuid>, SelectionError> {
        if viewer.is_bypass() {
            return Err(SelectionRefusal::BypassViewerInRenderingPass.into());
        }
        if selected.is_empty() || limit <= 0 {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            r#"
            SELECT e.id
              FROM public.edges e
             WHERE e.source_type = 'claim' AND e.target_type = 'claim'
               AND (e.source_id = ANY($1)) <> (e.target_id = ANY($1))
               /* {EDGE_VISIBILITY:e} */
             ORDER BY e.id
             LIMIT $2
            "#,
            3,
        );
        let mut query = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(selected)
            .bind(limit.min(MAX_BOUNDARY_EDGE_SAMPLE));
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| SelectionError::Db(DbError::QueryFailed { source }))
    }

    // =====================================================================
    // THE COMPOSED ENTRY POINT — the only door a request path may use.
    // =====================================================================

    /// Run the whole selection pass and return it as an [`UnfilteredSelection`].
    ///
    /// Closure first, then the mandatory content-lineage hull over the closure's
    /// output, iterated to a fixed point. The result is the frozen id set a plan
    /// stores, and it is returned in a wrapper whose only id-bearing exits take
    /// the ACTOR's viewer or write into a FORCE-protected table.
    ///
    /// # Authority and connection
    ///
    /// `viewer` must be a BYPASS viewer minted with
    /// [`crate::visibility::SystemReason::PrivatizationSelection`], and `conn`
    /// must be the MAINTENANCE connection: `EXECUTE` on both migration-080
    /// selection functions is granted to `epigraph_maintenance` alone. The
    /// reason cannot be checked from a `Viewer` — it is not carried on the value
    /// — so this is a contract on the caller, and
    /// `crates/epigraph-api/src/routes/privatization.rs` is the one production
    /// caller that honours it.
    ///
    /// # A statement timeout is applied to `conn`, and it is not decoration
    ///
    /// FINAL-PLAN's PR-18 acceptance clause 1 requires a 17-seed / depth-3
    /// preview to return "within `statement_timeout`". The maintenance
    /// connection carries whatever bound its pool was built with, which for the
    /// api server is none; the closure and the hull are the two statements in
    /// the system that can walk the whole edge corpus, and the hull is a LOOP of
    /// them. So the bound is applied here, on the connection, before the first
    /// statement, through the same `epigraph_db::apply_statement_timeout` the
    /// job pool uses. An overrun surfaces as `57014 query_canceled`, which
    /// [`SelectionError::Db`] carries to the route as a 500 rather than as a
    /// silently truncated plan.
    ///
    /// # THE BOUND IS SCOPED TO THIS CALL, AND THAT COST A REVISION TO GET RIGHT
    ///
    /// `apply_statement_timeout` issues a SESSION-scope `SET`, not a `SET
    /// LOCAL` — there is no enclosing transaction here to make `LOCAL` mean
    /// anything. An earlier revision of this function left the bound in place
    /// and justified it with "the caller drops the connection back to the pool,
    /// and every pool issues its own `after_connect` settings". That
    /// justification is WRONG: `after_connect` fires once when a physical
    /// connection is established, not on each checkout, and `ScopedPool`'s
    /// `after_release` scrub covers the three tenancy GUCs and nothing else. So
    /// the bound outlived the request and applied to whatever ran next on that
    /// connection — and the maintenance connection used to be drawn from the
    /// APPLICATION pool when no dedicated maintenance pool was attached, which is
    /// what every fixture does (today only through the test-only opt-in;
    /// production refuses, backlog e27ad9b6). A privatization preview could therefore pin a
    /// 30-second cap on a request-path connection.
    ///
    /// So the prior value is read with `SHOW`, and restored on EVERY exit
    /// including the error ones. `SHOW` returns a unit-suffixed string (`0`,
    /// `30s`, `45min`), which is why the restore quotes it rather than
    /// interpolating a bare token.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal`] for a bad request — including FINAL-PLAN §3.1's two
    /// ceilings; [`DbError`] for a query fault or a timeout.
    pub async fn select(
        conn: &mut PgConnection,
        viewer: &Viewer,
        request: ClosureRequest<'_>,
        statement_timeout: std::time::Duration,
    ) -> Result<UnfilteredSelection, SelectionError> {
        let previous = crate::pool::read_statement_timeout(conn)
            .await
            .map_err(|source| SelectionError::Db(DbError::QueryFailed { source }))?;

        crate::pool::apply_statement_timeout(conn, statement_timeout)
            .await
            .map_err(|source| SelectionError::Db(DbError::QueryFailed { source }))?;

        let selected = match Self::select_closure(conn, viewer, request).await {
            Ok(closure) => {
                Self::select_content_lineage_hull(conn, viewer, &closure, request.node_cap).await
            }
            Err(e) => Err(e),
        };

        // Restored BEFORE the `?` on `selected`, so a refusal or a timeout
        // leaves the connection exactly as it was found.
        let restored = crate::pool::restore_statement_timeout(conn, &previous).await;

        let hulled = selected?;
        restored.map_err(|source| SelectionError::Db(DbError::QueryFailed { source }))?;
        Ok(UnfilteredSelection { items: hulled })
    }

    // =====================================================================
    // PERSISTED PLANS — reads, through migration 087's SELECT policies.
    //
    // None of the three takes a `Viewer`, and that is the honest shape rather
    // than an omission: `privatization_plans` and `privatization_plan_items`
    // have no `visibility` column and no `owner_group_id`, so there is no
    // predicate to splice. Their tenancy is 087's policy — instance admin AND
    // group admin of the plan's target group — and the CONNECTION is what
    // selects it. Give them a stamped app connection; see the module doc.
    //
    // ALL THREE ARE NAMED `*_conn`, AND THE SUFFIX IS THE CONTROL, NOT A STYLE.
    // `visibility_lint.rs::every_conn_taking_repo_fn_takes_a_viewer_or_is_exempt`
    // selects on the NAME, so a viewer-less `&mut PgConnection` read called
    // anything else escapes it, escapes the viewer-spending lint (which selects
    // on the parameter list mentioning `Viewer`) and escapes the executor lint
    // (which selects on `PgExecutor`) — three registers, none of them reached.
    // An earlier revision of this slice shipped these three without the suffix
    // and was therefore registered nowhere. They are now enumerated in
    // `CONN_WITHOUT_VIEWER` with their reasons, so the next author who widens
    // one of them into a join over `claims` has to edit a register to do it.
    // =====================================================================

    /// One plan by id, or `None` when the connection's principal may not read it.
    ///
    /// **A missing row and a denied row are the same answer here, deliberately.**
    /// RLS filters rather than errors, so a plan the caller does not administer
    /// is absent, and the route turns that into a 404. Distinguishing the two
    /// would be an existence oracle over every other admin's plans, which is one
    /// half of the cross-tenant read §6.5.2 records.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn load_plan_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<Option<PlanRow>, DbError> {
        sqlx::query_as::<_, PlanRow>(&format!(
            "SELECT {PLAN_ROW_COLUMNS}
               FROM public.privatization_plans p
              WHERE p.id = $1"
        ))
        .bind(plan_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Every plan the connection's principal may read, newest first.
    ///
    /// # TWO INDEPENDENT CONTROLS, WHICH IS A REVERSAL OF THIS FUNCTION'S FIRST
    /// SHAPE
    ///
    /// §6.5.7's `GET /plans` row says "rows filtered to plans whose target group
    /// the caller administers". An earlier revision left that filter entirely to
    /// 087's policy and argued the case in this doc: "a handler-side copy of a
    /// policy predicate is a second place for it to drift, and the policy is the
    /// one that binds." The argument is real but it is outweighed here, and the
    /// two sibling reads of this same table settle it —
    /// [`Self::load_plan_conn`]'s callers re-check FINAL-PLAN §6.6 against the
    /// plan's own `target_group_id` on a maintenance connection, so `get_plan`
    /// and `get_plan_items` each carry a second control and this one carried
    /// none. It is also the shape [`Self::visible_previews`] documents as
    /// correct: a spliced predicate PLUS the policy, each an independent filter.
    ///
    /// The rows this endpoint serves are the ones FINAL-PLAN §6.5.2 names — one
    /// admin's view of another admin's plans — so a single event that stops the
    /// policy from binding on this connection (an unstamped connection, a future
    /// `NO FORCE`, a dropped policy, a fixture reusing a privileged role) had
    /// nothing behind it. The `WHERE` below is therefore the §6.6 conjunction
    /// expressed with the SAME session helpers 087 uses, not a paraphrase of it:
    /// they cannot drift apart without the helpers themselves changing, which
    /// changes both at once.
    ///
    /// **The consequence, stated:** this statement now returns NOTHING on a
    /// connection whose `epigraph.principal_id` is unstamped, including a
    /// `#[sqlx::test]` superuser pool, and nothing on a bypass connection —
    /// there is deliberately no `epigraph_bypass()` arm, because no maintenance
    /// caller lists plans and adding one would re-open exactly what this closes.
    ///
    /// # The page
    ///
    /// Up to `limit` plans strictly after `after` in `(created_at DESC,
    /// id DESC)` order, the order a [`KeysetPosition`] is defined in. A position
    /// only moves where the read starts: the predicate below still decides every
    /// row, so a position naming a plan the caller may not read serves nothing
    /// more. `created_at` is never updated, so a plan that changes state between
    /// two pages neither moves nor repeats.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn list_plans_conn(
        conn: &mut PgConnection,
        state: Option<&str>,
        target_group_id: Option<Uuid>,
        after: Option<KeysetPosition>,
        limit: i64,
    ) -> Result<Vec<PlanRow>, DbError> {
        sqlx::query_as::<_, PlanRow>(&format!(
            r#"
            SELECT {PLAN_ROW_COLUMNS}
              FROM public.privatization_plans p
             WHERE ($1::text IS NULL OR p.state = $1)
               AND ($2::uuid IS NULL OR p.target_group_id = $2)
               AND (SELECT public.epigraph_is_instance_admin(
                             (SELECT public.epigraph_principal_id())))
               AND public.epigraph_is_group_admin(p.target_group_id)
               AND ($3::timestamptz IS NULL
                    OR (p.created_at, p.id) < ($3::timestamptz, $4::uuid))
             ORDER BY p.created_at DESC, p.id DESC
             LIMIT $5
            "#
        ))
        .bind(state)
        .bind(target_group_id)
        .bind(after.map(|a| a.created_at))
        .bind(after.map(|a| a.id))
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// One page of a plan's frozen item set, positionally: up to `limit` items
    /// matching `filter`, after position `after` (0 for the first page).
    ///
    /// The rows carry entity ids, so a caller MUST re-render them under the
    /// actor's own viewer before serialising — 087's policy establishes that the
    /// caller administers the plan's target group, which is not the same
    /// property as being able to read each selected claim. `entity_id` reaching
    /// this function is exactly the "complete index of every private entity id"
    /// migration 082's header names; [`Self::visible_previews`] is what decides
    /// which of them may be spoken aloud.
    ///
    /// # WHY THE PAGE IS A POSITION AND NOT A KEYSET
    ///
    /// The first revision paged with a keyset — `(kind, entity_id) > ($2, $3)`
    /// over the same `ORDER BY`. That made an ENTITY ID the ordering key of a
    /// read whose whole point is that the caller may be permitted to see only a
    /// COUNT of some of those entities, in both directions: the id had to leave
    /// the process to become the next page's token, and the next request had to
    /// be allowed to choose one. Neither is compatible with
    /// `not_visible_to_actor`, which exists precisely because some rows on this
    /// page must never be named.
    ///
    /// A position is safe here for a reason specific to this table rather than as
    /// a general preference: the item set is FROZEN at plan creation, this table
    /// has no DELETE policy under `FORCE` and its only INSERT is the freeze, and
    /// the cardinality is already disclosed to this same caller as
    /// `privatization_plans.item_count`. So the set cannot shift under a reader,
    /// there is no skipped-row hazard, and the position discloses nothing the
    /// plan row did not.
    ///
    /// **Migration 088 adds an UPDATE policy and the argument survives it,
    /// deliberately checked rather than assumed.** What 088 lets the apply
    /// handler move is `state`, `applied_at` and `error`. The `ORDER BY` is
    /// `(kind, entity_id)`, neither of which is writable by any policy, so a
    /// concurrent apply changes what a page SAYS and never which rows are on it.
    /// A keyset over `state` would not have that property, which is a second
    /// reason not to reintroduce one.
    ///
    /// # WHY THE POSITION IS COUNTED BEFORE THE FILTER
    ///
    /// A position among the MATCHING rows would lose that: under
    /// `state = 'pending'`, an apply that moves the first page's items out of
    /// the filter shifts every later match forward, and the next page skips as
    /// many. [`PlanItemRow::position`] is numbered over the whole frozen set and
    /// the filter is applied after, so it is fixed at the freeze and one cursor
    /// means the same place under every filter.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn load_plan_items_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        filter: PlanItemFilter<'_>,
        after: i64,
        limit: i64,
    ) -> Result<Vec<PlanItemRow>, DbError> {
        sqlx::query_as::<_, PlanItemRow>(
            r#"
            SELECT f.kind, f.entity_id, f.depth, f.via, f.state, f.position
              FROM (SELECT i.kind, i.entity_id, i.depth, i.via, i.state,
                           row_number() OVER (ORDER BY i.kind, i.entity_id) AS position
                      FROM public.privatization_plan_items i
                     WHERE i.plan_id = $1) f
             WHERE f.position > $2
               AND ($3::text IS NULL OR f.state = $3)
               AND ($4::text IS NULL OR f.kind = $4)
               AND ($5::int IS NULL OR f.depth = $5)
             ORDER BY f.position
             LIMIT $6
            "#,
        )
        .bind(plan_id)
        .bind(after)
        .bind(filter.state)
        .bind(filter.kind)
        .bind(filter.depth)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Create the plan row, COMPLETE, on the MAINTENANCE connection.
    ///
    /// # Why the row is inserted already `previewed`, and not updated into it
    ///
    /// The natural shape — INSERT `state='selecting'`, run the selection, UPDATE
    /// the digest and counts and move to `previewed` — was IMPOSSIBLE when this
    /// function was written: migration 087 covered SELECT and INSERT only, and
    /// under `FORCE` an uncovered command is denied to EVERY role, bypass
    /// included.
    ///
    /// **Migration 088 has since added the UPDATE policy, so the shape is now
    /// merely wrong rather than impossible, and the argument for writing the row
    /// COMPLETE is worth restating because the mechanical obstacle is gone.**
    /// `plan_digest` and `item_count` describe the frozen set. A row that exists
    /// with a placeholder digest is a row another connection can read — 087's
    /// SELECT policy admits it the instant it commits — and a `previewed` plan
    /// whose digest does not describe its items is exactly what
    /// `apply`'s staleness check exists to refuse. Writing it once, after the
    /// selection, means that window never opens.
    ///
    /// The `approve`/`apply`/`abort`/`revert` transitions are
    /// [`Self::transition_plan_conn`]'s, and each is conditional on the state it
    /// expects to find for the same reason.
    ///
    /// 087's INSERT arm is `epigraph_bypass()` only, and 080 REVOKEs INSERT on
    /// this table from `epigraph_app`, so this cannot succeed anywhere else.
    /// Migration 081's `epigraph_privatization_plan_guard` fires on the INSERT
    /// and enforces the target group's 24-hour maturity and two-other-live-admins
    /// plurality in the database; the HTTP layer checks the same two conditions
    /// first so the refusal is a 403 with a reason rather than a raw SQLSTATE.
    ///
    /// # It returns `created_at` as well as `id`, and that is not convenience
    ///
    /// `expires_at` is DERIVED (`created_at + 4h`) because migration 080 stores
    /// no such column. A caller that derived it from its own `Utc::now()` would
    /// report a different TTL endpoint on `POST /plans` than `GET /plans/:id`
    /// serves for the same row, by the width of the freeze and the rendering
    /// pass. Returning the persisted timestamp gives both surfaces ONE base.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault — including the guard's `RAISE`, which the
    /// route maps to a 403.
    pub async fn create_previewed_plan(
        conn: &mut PgConnection,
        new: NewPlan<'_>,
    ) -> Result<(Uuid, chrono::DateTime<chrono::Utc>), DbError> {
        sqlx::query_as::<_, (Uuid, chrono::DateTime<chrono::Utc>)>(
            r#"
            INSERT INTO public.privatization_plans
                   (state, mode, target_group_id, selector, on_conflict, pad_to,
                    created_by, plan_digest, item_count, authors_losing_count)
            VALUES ('previewed', $1, $2, $3, $4, $5, $6, $7, $8, $9)
            RETURNING id, created_at
            "#,
        )
        .bind(new.mode)
        .bind(new.target_group_id)
        .bind(new.selector)
        .bind(new.on_conflict)
        .bind(new.pad_to)
        .bind(new.created_by)
        .bind(new.plan_digest)
        .bind(new.item_count)
        .bind(new.authors_losing_count)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    // =====================================================================
    // APPLY / REVERT — the plan state machine, and the batch mutation.
    //
    // Everything below runs on the MAINTENANCE connection and is unreachable
    // from any other. Two independent reasons, and both are load-bearing:
    //
    //   * migration 080 REVOKEs INSERT, UPDATE and DELETE on both plan tables
    //     FROM `epigraph_app`, and
    //   * migration 088's UPDATE policies on both tables have a single
    //     `epigraph_bypass()` / `epigraph_definer_bypass()` disjunct.
    //
    // AND NONE OF THAT IS THE AUTHORIZATION. On this connection
    // `epigraph_bypass()` is true, so every RLS `WITH CHECK`, the
    // `writable_groups` gate and 074's declassification guard are things this
    // code can satisfy at will. FINAL-PLAN §6.5.5's re-validation in the job
    // handler is what decides whether a plan may move, and these functions are
    // the primitives it decides WITH. A caller that skips the re-validation and
    // calls `transition_plan_conn` directly gets an unapproved, stale-digest
    // privatization with no error — which is why the handler carries the
    // re-read `FOR UPDATE` and this module carries none of it.
    //
    // NAMED `*_conn` TO THE LAST ONE. `visibility_lint.rs`'s conn lint selects
    // on the SUFFIX, so a viewer-less connection-taking repo function called
    // anything else is invisible to it, to the viewer-spending lint and to the
    // executor lint at once. Each is enumerated in `CONN_WITHOUT_VIEWER` with
    // its reason.
    // =====================================================================

    /// Re-read a plan `FOR UPDATE`, for the handler's re-validation.
    ///
    /// The row lock is the point: FINAL-PLAN §6.5.5 requires the six conditions
    /// to be checked against a row nothing else can move between the check and
    /// the state flip. `FOR UPDATE` and not `FOR NO KEY UPDATE`, because the
    /// flip that follows is an UPDATE of `state`.
    ///
    /// Returns `None` when no such plan exists. On a stamped app connection it
    /// would also return `None` for a plan 087's SELECT policy hides, which is
    /// why this must be given the maintenance connection: a handler that read a
    /// filtered `None` would abort a legitimate plan.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault, including `55P03 lock_not_available` when
    /// the caller has set a `lock_timeout` and another transaction holds the row.
    pub async fn load_plan_for_update_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<Option<PlanRow>, DbError> {
        sqlx::query_as::<_, PlanRow>(&format!(
            "SELECT {PLAN_ROW_COLUMNS}
               FROM public.privatization_plans p
              WHERE p.id = $1
                FOR UPDATE"
        ))
        .bind(plan_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Move a plan through its state machine.
    ///
    /// One function rather than five, because all five arms are the same
    /// decision — "this plan may now be in that state" — and splitting them
    /// spreads the guard conditions over five `WHERE` clauses that then drift.
    /// Every arm is CONDITIONAL on the state it expects to find, and returns the
    /// affected row count so the caller can tell "moved" from "someone else
    /// moved it first" without a second read.
    ///
    /// # The guards live in the `WHERE`, not in the caller
    ///
    /// [`PlanTransition::Approve`] refuses a plan that is not `previewed` or
    /// that already carries an approver, so a double approval is a zero row
    /// count rather than a silent overwrite of the first approver's identity.
    /// [`PlanTransition::Dispatch`] refuses any state outside `from_states`, so
    /// two concurrent `apply` calls cannot both flip a plan to `applying` and
    /// enqueue two jobs against it.
    ///
    /// # What this does NOT check
    ///
    /// The four-eyes rule and the approver's group-admin status. Those are
    /// migration 080's `pp_four_eyes` CHECK and 081's
    /// `epigraph_privatization_approver_guard`, which bind this connection too —
    /// a trigger and a constraint are not RLS and `epigraph_bypass()` does not
    /// reach them. The route checks them first so the refusal carries a reason;
    /// the database is what makes the refusal true.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault, including `23514` from `pp_four_eyes` and
    /// `42501` from the approver guard.
    pub async fn transition_plan_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        transition: PlanTransition<'_>,
    ) -> Result<u64, DbError> {
        let result = match transition {
            PlanTransition::Approve { approver } => {
                sqlx::query(
                    r#"
                    UPDATE public.privatization_plans
                       SET approved_by = $2, approved_at = now(),
                           state = 'approved', updated_at = now()
                     WHERE id = $1 AND state = 'previewed' AND approved_by IS NULL
                    "#,
                )
                .bind(plan_id)
                .bind(approver)
                .execute(&mut *conn)
                .await
            }
            PlanTransition::AcknowledgeAuthorLoss => {
                sqlx::query(
                    r#"
                    UPDATE public.privatization_plans
                       SET acknowledge_author_loss = true, updated_at = now()
                     WHERE id = $1 AND state IN ('previewed', 'approved')
                    "#,
                )
                .bind(plan_id)
                .execute(&mut *conn)
                .await
            }
            PlanTransition::Dispatch {
                dispatched_by,
                to_state,
                from_states,
            } => {
                sqlx::query(
                    r#"
                    UPDATE public.privatization_plans
                       SET state = $3, dispatched_by = $2,
                           cursor_kind = NULL, cursor_depth = NULL, cursor_id = NULL,
                           updated_at = now()
                     WHERE id = $1 AND state = ANY($4)
                    "#,
                )
                .bind(plan_id)
                .bind(dispatched_by)
                .bind(to_state)
                .bind(from_states)
                .execute(&mut *conn)
                .await
            }
            PlanTransition::Cursor { kind, depth, id } => {
                sqlx::query(
                    r#"
                    UPDATE public.privatization_plans
                       SET cursor_kind = $2, cursor_depth = $3, cursor_id = $4,
                           updated_at = now()
                     WHERE id = $1
                    "#,
                )
                .bind(plan_id)
                .bind(kind)
                .bind(depth)
                .bind(id)
                .execute(&mut *conn)
                .await
            }
            PlanTransition::Drift { ids } => {
                sqlx::query(
                    r#"
                    UPDATE public.privatization_plans
                       SET drift_ids = $2, updated_at = now()
                     WHERE id = $1
                    "#,
                )
                .bind(plan_id)
                .bind(ids)
                .execute(&mut *conn)
                .await
            }
            PlanTransition::Finish { state, from_states } => {
                sqlx::query(
                    r#"
                    UPDATE public.privatization_plans
                       SET state = $2, updated_at = now()
                     WHERE id = $1
                       AND (cardinality($3::text[]) = 0 OR state = ANY($3))
                    "#,
                )
                .bind(plan_id)
                .bind(state)
                .bind(from_states)
                .execute(&mut *conn)
                .await
            }
        };
        result
            .map(|r| r.rows_affected())
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// Recompute the plan digest FROM THE FROZEN ITEMS, at dispatch time.
    ///
    /// FINAL-PLAN §6.5.5 is explicit that the handler compares the stored
    /// `plan_digest` against "a digest recomputed from `privatization_plan_items`
    /// at dispatch time" rather than trusting the stored value. Reading the
    /// stored value twice and comparing it with itself is the shape that passes
    /// a test and checks nothing.
    ///
    /// The ordering here does not matter: [`Self::plan_digest`] sorts and
    /// dedupes, so the digest is a property of the SET.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn frozen_digest_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<[u8; 32], DbError> {
        let rows = sqlx::query_as::<_, (String, Uuid)>(
            r#"
            SELECT i.kind, i.entity_id
              FROM public.privatization_plan_items i
             WHERE i.plan_id = $1
            "#,
        )
        .bind(plan_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Ok(Self::plan_digest(&rows))
    }

    /// Is `agent_id` a LIVE `role='admin'` member of `group_id`?
    ///
    /// FINAL-PLAN §6.5.5 requires this to be re-checked at dispatch, "because
    /// membership can be revoked between approve and dispatch". Migration 081's
    /// approver guard enforces it on the approving UPDATE and cannot enforce it
    /// afterwards; this is the dispatch-time half.
    ///
    /// Not through `epigraph_is_group_admin`, which reads the SESSION
    /// principal rather than an argument: the question here is about the
    /// APPROVER, who is not the session principal on a job connection.
    ///
    /// LIVE admins only (backlog a91d957d): it reads migration 273's
    /// `epigraph_group_live_roster(group)`, so an unrevoked `admin` row that no
    /// longer counts (164's and 235's lapse rules, the ones every viewer
    /// resolve applies) does not carry an approval to dispatch. The roster
    /// answers on the maintenance connection the job handler runs on
    /// (`epigraph_bypass()`); on any connection that may not read the group's
    /// roster it reads no row and this answers `false` (fail-closed).
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn is_live_group_admin_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        agent_id: Uuid,
    ) -> Result<bool, DbError> {
        sqlx::query_scalar::<_, bool>(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM public.epigraph_group_live_roster($1) r
                 WHERE r.agent_id = $2
                   AND r.role = 'admin')
            "#,
        )
        .bind(group_id)
        .bind(agent_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Take the ONE global privatization advisory lock and bound the batch.
    ///
    /// # Why one global lock and not one per plan (ops F12)
    ///
    /// `privatization_one_active_per_group` is unique on `target_group_id`, so
    /// two plans against DIFFERENT groups can be in flight at once and can touch
    /// the same boundary `edges` rows in opposite orders. Deepest-first
    /// guarantees the downward-closure invariant, not lock order. FINAL-PLAN
    /// §6.5.5's fix is one global lock, and there is no stated need for
    /// concurrent plans.
    ///
    /// The lock orders only the acts that take it. A claim writer that does not,
    /// such as `ClaimRepository::consolidate_act_conn` and the edge migration
    /// after it, can hold claims this batch wants: they lock their claims in id
    /// order before any edge, as a revert does before it writes, and so queue
    /// with it.
    ///
    /// `pg_advisory_xact_lock` and not the session form: the lock must be
    /// released by the COMMIT that ends the batch, including the commit that
    /// happens when a `kill -9` closes the connection.
    ///
    /// # The two `SET LOCAL` bounds
    ///
    /// `lock_timeout = '3s'` and `statement_timeout = '60s'`, both from
    /// §6.5.5's ops-F11 correction. They are `LOCAL`, so they end with the
    /// transaction rather than outliving it on a pooled connection — the hazard
    /// [`Self::select`]'s doc records at length for the session-scope spelling.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault. A `55P03` here means another privatization
    /// batch holds the lock, which is a retry rather than a refusal.
    pub async fn begin_batch_conn(conn: &mut PgConnection) -> Result<(), DbError> {
        // ORDER MATTERS. `lock_timeout` is set BEFORE the advisory lock is
        // taken, or the very first thing this function does is an unbounded
        // wait — which is the wait the bound exists for.
        for statement in [
            "SET LOCAL lock_timeout = '3s'",
            "SET LOCAL statement_timeout = '60s'",
        ] {
            sqlx::query(statement)
                .execute(&mut *conn)
                .await
                .map_err(|source| DbError::QueryFailed { source })?;
        }
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(PRIVATIZATION_LOCK_KEY)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        Ok(())
    }

    /// One batch of a plan's remaining work, LOCKED.
    ///
    /// # `FOR UPDATE`, never `SKIP LOCKED`
    ///
    /// FINAL-PLAN §6.5.5 says so in those words, and the reason is that every
    /// item must be processed exactly once. `SKIP LOCKED` would silently leave
    /// a contended item `pending` while the plan advanced to `applied`, which is
    /// a privatization that reports success over a public claim.
    ///
    /// # The order IS the invariant
    ///
    /// `deepest_first` selects `ORDER BY depth DESC` for apply and
    /// `ORDER BY depth ASC` for revert. §6.5.5: at every commit boundary the
    /// private set is closed downward under the content-derivation relation, so
    /// a `kill -9` leaves a downward-closed prefix private rather than a private
    /// parent with public `decomposes_to` children. Revert is the mirror.
    ///
    /// The secondary keys (`kind`, `entity_id`) make the order TOTAL, which is
    /// what makes `privatization_resume.rs`'s "the final state equals the
    /// uninterrupted result" assertion meaningful rather than probabilistic.
    ///
    /// # `kind = 'claim'` matches what the batch can actually move
    ///
    /// [`UnfilteredSelection::freeze_into`] is the only writer of
    /// `privatization_plan_items` and writes `'claim'` for every row, so today
    /// this predicate excludes nothing. It is here because
    /// [`Self::mark_items_conn`], [`Self::restrict_claims_conn`] and
    /// [`Self::record_item_audit_conn`] all act on claims only: an item of some
    /// other kind would be selected by every batch, marked by none, and the
    /// batch loop would not terminate. PR-21's seal work is the slice most
    /// likely to add an `evidence` row, and a non-terminating loop holding the
    /// global privatization lock is the wrong way to find that out.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn next_batch_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        item_state: &str,
        deepest_first: bool,
        limit: i64,
    ) -> Result<Vec<PlanWorkItem>, DbError> {
        let order = if deepest_first { "DESC" } else { "ASC" };
        sqlx::query_as::<_, PlanWorkItem>(&format!(
            "SELECT i.kind, i.entity_id, i.depth,
                    i.before_visibility, i.before_owner_group_id
               FROM public.privatization_plan_items i
              WHERE i.plan_id = $1 AND i.state = $2 AND i.kind = 'claim'
              ORDER BY i.depth {order}, i.kind, i.entity_id
              LIMIT $3
                FOR UPDATE"
        ))
        .bind(plan_id)
        .bind(item_state)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Move a batch of items to a terminal per-item state.
    ///
    /// `applied_at` is stamped on every transition and not only on `applied`,
    /// because the column records WHEN THE ITEM WAS LAST DECIDED; a `failed`
    /// item with a NULL timestamp is indistinguishable from one the handler
    /// never reached.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn mark_items_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        kind: &str,
        entity_ids: &[Uuid],
        state: &str,
        error: Option<&str>,
    ) -> Result<u64, DbError> {
        if entity_ids.is_empty() {
            return Ok(0);
        }
        sqlx::query(
            r#"
            UPDATE public.privatization_plan_items i
               SET state = $4, applied_at = now(), error = $5
             WHERE i.plan_id = $1 AND i.kind = $2 AND i.entity_id = ANY($3)
            "#,
        )
        .bind(plan_id)
        .bind(kind)
        .bind(entity_ids)
        .bind(state)
        .bind(error)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Lock `claim_ids`' rows in ascending id order, before a multi-claim
    /// write takes them in its planner's order (backlog d1818fd0).
    ///
    /// `epigraph_publicize_claims` and `epigraph_share_claims_with_team` lock
    /// their claims in id order. An `UPDATE … WHERE c.id = ANY(…)` or `UPDATE … FROM
    /// unnest(…)` locks in whatever order its plan visits the rows (heap order
    /// under a sequential or bitmap scan, the array's order under a nested
    /// loop), so the same two claims taken in opposite orders by such a write
    /// and a publicize deadlock and Postgres aborts one with `40P01`. Taking
    /// every lock here first, in the publicize's order, makes the two wait for
    /// each other instead.
    ///
    /// Through migration 545's lock function, as those acts do: `FOR UPDATE`,
    /// because the batch waits for the open links to these claims anyway (544),
    /// and in short turns, so that a writer of such links which needs one of the
    /// claims is never ended as a deadlock's victim. Without all of them after
    /// the session's `lock_timeout`, or 5 s when that is longer or unset, it fails
    /// (`VIS04`, 40001) and nothing was changed.
    ///
    /// The caller's row security applies (a locking read is filtered by the
    /// UPDATE policies), so a row this cannot lock is one the write cannot
    /// update either.
    async fn lock_claims_in_id_order_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
    ) -> Result<(), DbError> {
        sqlx::query("SELECT public.epigraph_lock_claims_for_audience_change($1, $1)")
            .bind(claim_ids)
            .execute(&mut *conn)
            .await
            .map(|_| ())
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// The lock on `workflows` that writing a row takes, before a step locks anything
    /// else: `reown-workflows` locks that table against writers first and its links
    /// after. A row lock does not wait for that command, so a step without this would
    /// hold links by the time its write does.
    async fn lock_workflows_for_writes_conn(conn: &mut PgConnection) -> Result<(), DbError> {
        sqlx::query("LOCK TABLE public.workflows IN ROW EXCLUSIVE MODE")
            .execute(&mut *conn)
            .await
            .map(|_| ())
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// Lock the PUBLIC `workflows` rows that execute any of `claim_ids`, in id
    /// order, before the batch locks a claim.
    ///
    /// `add_step`, `delete_step` and `evolve_step` lock the plan first
    /// (`WorkflowRepository::lock_for_plan_edit`) and its steps after. The
    /// batch writes both too: the claims, then the rows
    /// [`Self::restrict_plan_workflows_conn`] moves. Taking the rows here first
    /// gives every one of them the same order, so a plan edit and a batch wait
    /// for each other and neither is ended as a deadlock. As a share locks them
    /// (migration 545), against the links being written to them too, and for no
    /// longer than it asks for the claims. Only a public row can
    /// be moved by the batch, so only those are locked; the later statement
    /// still decides, on the state after the claims moved, which of them move.
    async fn lock_public_plans_of_claims_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
    ) -> Result<(), DbError> {
        Self::lock_workflows_for_writes_conn(conn).await?;
        let plans: Vec<Uuid> = sqlx::query_scalar(
            "SELECT w.id FROM public.workflows w \
              WHERE w.visibility = 'public' \
                AND EXISTS (SELECT 1 FROM public.edges e \
                             WHERE e.source_id = w.id \
                               AND e.source_type = 'workflow' AND e.target_type = 'claim' \
                               AND e.relationship = 'executes' \
                               AND e.target_id = ANY($1)) \
              ORDER BY w.id",
        )
        .bind(claim_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        crate::WorkflowRepository::lock_rows_for_audience_change(conn, &plans).await
    }

    /// `restrict`: move a batch of claims into the target group.
    ///
    /// This is the whole of `restrict` mode. `content`, `content_tsv` and
    /// `embedding` are NOT in the statement — FINAL-PLAN §6.5.4's argument is
    /// that they are three columns of the same row, RLS is row-level, and the
    /// predicate that hides one hides all three atomically, so retaining them
    /// leaks nothing beyond what retaining `content` already leaks. That is what
    /// makes acceptance clause 6's bit-identity assertion true by construction
    /// rather than by care.
    ///
    /// # It fans out through a trigger, and that is deliberate
    ///
    /// Migration 072's statement-level `AFTER UPDATE` on `claims`
    /// (`epigraph_propagate_tenancy`) copies the new tenancy to the derived
    /// tables and recomputes the `edges` meet over BOTH endpoints. So this one statement is
    /// the claims UPDATE, the evidence UPDATE and most of the boundary-edge meet
    /// §6.5.5 lists as three separate steps. **That is a correction to the plan,
    /// which was written before 072 existed in this form.** What the trigger
    /// does NOT do is widen an edge — its `NOT (e.visibility = 'group' AND
    /// m.v = 'public')` guard — which is why revert still needs
    /// [`Self::recompute_boundary_meet_conn`] explicitly.
    ///
    /// # The `IS DISTINCT FROM` guard is what makes a batch re-runnable
    ///
    /// A re-dispatched job that re-processes a committed batch changes no row,
    /// fires no trigger (072's firing gate is the same comparison) and writes no
    /// derived row. §6.5.5's ops-F11 correction requires exactly this, and the
    /// previous revision's claim that it already held was false for nine of ten
    /// propagation arms.
    ///
    /// # IT RETURNS THE IDS IT CHANGED, AND THE CALLER MUST USE THEM
    ///
    /// The same `IS DISTINCT FROM` guard that makes a batch re-runnable also
    /// means a row already sitting in the target group is a NO-OP for this plan.
    /// That is an ordinary thing for a plan frozen while the row was public to
    /// meet — two plans against the same target group with overlapping frozen
    /// sets is not a race, because `privatization_one_active_per_group` excludes
    /// only CONCURRENT running plans. An item marked `applied` on the strength
    /// of having been looked at rather than moved would make the revert path
    /// write this plan's selection-time pre-image over a row this plan never
    /// changed, and that pre-image is typically `public`. So the return value is
    /// the set of rows this statement actually moved, and
    /// [`Self::restrict_plan_items_conn`], which the apply batch goes through,
    /// passes on exactly that set as [`PlanItemMoves::moved`].
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn restrict_claims_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        target_group_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        if claim_ids.is_empty() {
            return Ok(Vec::new());
        }
        // Lock order: by id, as 206's publicize locks (backlog d1818fd0).
        Self::lock_claims_in_id_order_conn(conn, claim_ids).await?;
        sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE public.claims c
               SET visibility = 'group', owner_group_id = $2, updated_at = now()
             WHERE c.id = ANY($1)
               AND (c.visibility IS DISTINCT FROM 'group'
                    OR c.owner_group_id IS DISTINCT FROM $2)
            RETURNING c.id
            "#,
        )
        .bind(claim_ids)
        .bind(target_group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// One apply batch's tenancy write: move the items that still stand where
    /// the preview froze them, and say what became of the rest.
    ///
    /// # Only a row that still carries its `before_*` pair moves
    ///
    /// `before_visibility` and `before_owner_group_id` are what a revert
    /// restores and what the operator reviewed. A row that has since been
    /// re-owned, narrowed or widened by another decision is not the row the
    /// preview described, and its frozen pair is not where it came from, so it
    /// is left alone and reported in [`PlanItemMoves::changed_since_preview`].
    ///
    /// # A row another group privately owns moves only by `policy`
    ///
    /// The plan-level answer ([`Self::judge_conflicts_conn`]) is given before
    /// the first batch; this is the row-level one, on the locked row. Under
    /// [`ConflictPolicy::ReassignAs`] the agent's admin membership in each
    /// owning group is read again here, so a membership that ends mid-run stops
    /// the rows it covered from moving.
    ///
    /// # Lock, then classify, then write
    ///
    /// The plans that execute the claims are locked first, then the claims
    /// ([`Self::lock_public_plans_of_claims_conn`]), then `edges` for the writes to
    /// come, then links. Separate statements on purpose. The classification must see the rows as
    /// they stand once every one of them is locked, and under READ COMMITTED a
    /// statement's snapshot is taken when it starts: classifying in the
    /// locking statement itself would judge rows by a snapshot older than the
    /// lock. The write is [`Self::restrict_claims_conn`], so there is one
    /// statement in this module that privatizes claims.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn restrict_plan_items_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        claim_ids: &[Uuid],
        target_group_id: Uuid,
        policy: ConflictPolicy,
    ) -> Result<PlanItemMoves, DbError> {
        if claim_ids.is_empty() {
            return Ok(PlanItemMoves::default());
        }
        Self::lock_public_plans_of_claims_conn(conn, claim_ids).await?;
        Self::lock_claims_in_id_order_conn(conn, claim_ids).await?;
        // LEFT JOIN: an item whose claim is gone still gets an answer.
        let sql = format!(
            "SELECT i.entity_id, c.owner_group_id,
                    COALESCE({ROW_IN_TARGET}, false),
                    COALESCE({ROW_AS_PREVIEWED}, false),
                    COALESCE({ROW_IS_PRIVATE}, false)
               FROM public.privatization_plan_items i
               LEFT JOIN public.claims c ON c.id = i.entity_id
              WHERE i.plan_id = $1 AND i.kind = 'claim' AND i.entity_id = ANY($3)
              ORDER BY i.entity_id"
        );
        let rows: Vec<(Uuid, Option<Uuid>, bool, bool, bool)> = sqlx::query_as(&sql)
            .bind(plan_id)
            .bind(target_group_id)
            .bind(claim_ids)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;

        super::plan_kept_link::lock_edges_for_writes_conn(conn).await?;
        let mut out = PlanItemMoves {
            links: Self::plan_links_conn(conn, plan_id, claim_ids).await?,
            kept: PlanKeptLink::record(conn, claim_ids).await?,
            ..PlanItemMoves::default()
        };
        let mut movable = Vec::with_capacity(rows.len());
        let mut conflicts = Vec::new();
        for (claim_id, owner, in_target, as_previewed, private) in rows {
            match owner {
                Some(_) if in_target => out.already_in_target.push(claim_id),
                Some(owner_group_id) if as_previewed && private => conflicts.push(PlanConflict {
                    claim_id,
                    owner_group_id,
                }),
                Some(_) if as_previewed => movable.push(claim_id),
                _ => out.changed_since_preview.push(claim_id),
            }
        }
        out.moved = Self::restrict_claims_conn(conn, &movable, target_group_id).await?;

        let left = match policy {
            ConflictPolicy::Leave => conflicts.clone(),
            ConflictPolicy::ReassignAs(agent) => {
                Self::conflicts_not_administered_conn(conn, &conflicts, agent).await?
            }
        };
        conflicts.retain(|c| !left.contains(c));
        out.conflicts_left = left.iter().map(|c| c.claim_id).collect();
        let ids: Vec<Uuid> = conflicts.iter().map(|c| c.claim_id).collect();
        Self::restrict_claims_conn(conn, &ids, target_group_id).await?;
        out.reassigned = conflicts;
        Ok(out)
    }

    /// The plan's CONFLICTS (FINAL-PLAN §6.5.2): pending items whose claim is
    /// private to a group other than the target, and still stands as the
    /// preview froze it.
    ///
    /// One predicate, shared with the apply batch's own classification, so the
    /// preview, the apply route, the job's re-validation and the batch agree on
    /// what a conflict is. A row that became another group's AFTER the preview
    /// is not one: it is a row the apply leaves alone under every policy
    /// ([`PlanItemMoves::changed_since_preview`]). Counting it here would turn
    /// a re-delivered `abort` run into a refusal half way through its batches.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn plan_conflicts_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        target_group_id: Uuid,
    ) -> Result<Vec<PlanConflict>, DbError> {
        sqlx::query_as::<_, PlanConflict>(&format!(
            "SELECT i.entity_id AS claim_id, c.owner_group_id
               FROM public.privatization_plan_items i
               JOIN public.claims c ON c.id = i.entity_id
              WHERE i.plan_id = $1 AND i.kind = 'claim' AND i.state = 'pending'
                AND {ROW_IS_PRIVATE} AND NOT {ROW_IN_TARGET} AND {ROW_AS_PREVIEWED}
              ORDER BY i.entity_id"
        ))
        .bind(plan_id)
        .bind(target_group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// How many claims an apply of this plan would move while they are sealed
    /// and carry evidence that is not (`sealed_with_plaintext_evidence`). The
    /// database refuses each such move, so the plan is refused before it.
    ///
    /// A sealed claim is private, so only `on_conflict = 'reassign'` moves one
    /// between groups: under any other policy the answer is zero.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn apply_meets_plaintext_count_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        target_group_id: Uuid,
        on_conflict: &str,
    ) -> Result<i64, DbError> {
        if on_conflict != "reassign" {
            return Ok(0);
        }
        let meets = sealed_with_plaintext_evidence("$2", "'group'");
        sqlx::query_scalar::<_, i64>(&format!(
            "SELECT count(*)
               FROM public.privatization_plan_items i
               JOIN public.claims c ON c.id = i.entity_id
              WHERE i.plan_id = $1 AND i.kind = 'claim' AND i.state = 'pending'
                AND NOT {ROW_IN_TARGET} AND {ROW_AS_PREVIEWED} AND {meets}"
        ))
        .bind(plan_id)
        .bind(target_group_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// [`Self::apply_meets_plaintext_count_conn`] for a revert: the claims it
    /// would give back that are sealed and carry evidence that is not. A claim
    /// the revert leaves where it stands ([`Self::revertible_plan_items_conn`])
    /// is not counted.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn revert_meets_plaintext_count_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        target_group_id: Uuid,
    ) -> Result<i64, DbError> {
        let meets =
            sealed_with_plaintext_evidence("i.before_owner_group_id", "i.before_visibility");
        let ids = sqlx::query_scalar::<_, Uuid>(&format!(
            "SELECT c.id
               FROM public.privatization_plan_items i
               JOIN public.claims c ON c.id = i.entity_id
              WHERE i.plan_id = $1 AND i.kind = 'claim' AND i.state = 'applied'
                AND {ROW_IN_TARGET} AND NOT {ROW_AS_PREVIEWED} AND {meets}"
        ))
        .bind(plan_id)
        .bind(target_group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        let found = Self::classify_reverts_conn(conn, plan_id, &ids, target_group_id).await?;
        Ok(i64::try_from(found.revertible.len()).unwrap_or(i64::MAX))
    }

    /// The plan's pending items whose claim is public and belongs to another
    /// group: rows an apply takes out of public reading AND out of that group's
    /// hands, without its say.
    ///
    /// For the preview only. They are not conflicts and block nothing.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn public_items_of_other_groups_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        target_group_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar::<_, Uuid>(&format!(
            "SELECT i.entity_id
               FROM public.privatization_plan_items i
               JOIN public.claims c ON c.id = i.entity_id
              WHERE i.plan_id = $1 AND i.kind = 'claim' AND i.state = 'pending'
                AND {ROW_PUBLIC_ELSEWHERE}
              ORDER BY i.entity_id"
        ))
        .bind(plan_id)
        .bind(target_group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// The members of `conflicts` whose owning group `agent` is not a live
    /// admin of.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn conflicts_not_administered_conn(
        conn: &mut PgConnection,
        conflicts: &[PlanConflict],
        agent: Uuid,
    ) -> Result<Vec<PlanConflict>, DbError> {
        let owners: std::collections::BTreeSet<Uuid> =
            conflicts.iter().map(|c| c.owner_group_id).collect();
        let mut administered = std::collections::BTreeSet::new();
        for owner in owners {
            if Self::is_live_group_admin_conn(conn, owner, agent).await? {
                administered.insert(owner);
            }
        }
        Ok(conflicts
            .iter()
            .copied()
            .filter(|c| !administered.contains(&c.owner_group_id))
            .collect())
    }

    /// May `dispatcher` apply this plan, given its conflicts and its
    /// `on_conflict`?
    ///
    /// `abort` needs there to be none; `reassign` needs `dispatcher` to be a
    /// live admin of every group that owns one (the caller has established the
    /// target group and `instance:admin`); `skip` needs nothing, because its
    /// conflicts stay where they are.
    ///
    /// The apply route asks this to refuse with a reason, and the job handler
    /// asks it again, which is the answer that counts.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn judge_conflicts_conn(
        conn: &mut PgConnection,
        plan: &PlanRow,
        dispatcher: Uuid,
    ) -> Result<ConflictVerdict, DbError> {
        if plan.on_conflict == "skip" {
            return Ok(ConflictVerdict::Resolved);
        }
        let conflicts = Self::plan_conflicts_conn(conn, plan.id, plan.target_group_id).await?;
        if conflicts.is_empty() {
            return Ok(ConflictVerdict::Resolved);
        }
        if plan.on_conflict != "reassign" {
            return Ok(ConflictVerdict::Abort(conflicts));
        }
        let open = Self::conflicts_not_administered_conn(conn, &conflicts, dispatcher).await?;
        Ok(if open.is_empty() {
            ConflictVerdict::Resolved
        } else {
            ConflictVerdict::NotAdministered(open)
        })
    }

    /// The conflicts among `candidates` the ACTOR can read, for a response.
    ///
    /// A RENDERING pass, like [`Self::visible_previews`]: `viewer` is the
    /// actor's own and a bypass viewer is refused, and the caller reports the
    /// ones absent from the answer as a count. `conn` should be the actor's
    /// stamped connection, whose policy on `groups` decides whether the owner
    /// is named.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal::BypassViewerInRenderingPass`] for a bypass viewer;
    /// [`DbError`] for a query fault.
    pub async fn visible_conflicts(
        conn: &mut PgConnection,
        viewer: &Viewer,
        candidates: &[Uuid],
        limit: i64,
    ) -> Result<Vec<VisibleConflict>, SelectionError> {
        if viewer.is_bypass() {
            return Err(SelectionRefusal::BypassViewerInRenderingPass.into());
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            r#"
            SELECT c.id AS claim_id, c.visibility::text AS current_visibility,
                   c.owner_group_id AS current_owner_group_id,
                   g.display_name::text AS current_owner_display_name
              FROM public.claims c
              LEFT JOIN public.groups g ON g.id = c.owner_group_id
             WHERE c.id = ANY($1)
               /* {VISIBILITY:c} */
             ORDER BY c.id
             LIMIT $2
            "#,
            3,
        );
        let mut query = sqlx::query_as::<_, VisibleConflict>(&sql)
            .bind(candidates)
            .bind(limit);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        Ok(query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?)
    }

    /// `restrict`, the plan half: move into the target group every PUBLIC
    /// `workflows` row whose plan this batch completed, and return each moved
    /// row with its pre-image (ruling R-98 Q8(a), backlog 630af617 (4)).
    ///
    /// # A row moves only with its WHOLE plan
    ///
    /// A row is moved when (a) it executes, at levels 0..2, one of
    /// `moved_claim_ids` (claims THIS batch moved, from
    /// [`Self::restrict_claims_conn`]), and (b) EVERY level 0..2 claim it
    /// executes is now `('group', target_group_id)`. Level 3 operation atoms
    /// are content-addressed across documents and say nothing about the plan
    /// (migration 183's rule), so they neither anchor nor block a move. Every
    /// `executes` edge counts, retracted or not, as the plan readers and 183's
    /// backfill count them.
    ///
    /// So a row with one structural claim still public, or private to ANOTHER
    /// group, is not part of this privatization as a unit and stays where it
    /// is: moving it would hide a public plan from every reader outside the
    /// target group, or take a plan away from the other group's members. A
    /// row already in some group is left alone too (it is private either way).
    ///
    /// # Evaluated on the batch's own state, under its lock
    ///
    /// It runs in the apply batch's transaction, after the claims UPDATE and
    /// behind [`Self::begin_batch_conn`]'s global lock, and locks the rows it
    /// moves (`FOR UPDATE`). So the decision is the handler's re-validation of
    /// these rows: it is made on the state at apply, never on a set frozen at
    /// plan time, and a row that gained a public step or was re-tenanted since
    /// the plan was frozen is not moved. Because the anchor is the claims this
    /// batch moved and the predicate reads the post-UPDATE state, a row moves
    /// in the batch that moves its LAST structural claim.
    ///
    /// The caller records the returned pre-images in the plan's audit trail
    /// ([`Self::record_workflow_moves_conn`]) on the same transaction; that
    /// record is what [`Self::restore_plan_workflows_conn`] reverses. (It is
    /// an audit row, not a plan item: plan items are the frozen, digested set
    /// the handler re-hashes before every run, and a row decided at apply is
    /// not part of it.)
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn restrict_plan_workflows_conn(
        conn: &mut PgConnection,
        moved_claim_ids: &[Uuid],
        target_group_id: Uuid,
    ) -> Result<Vec<WorkflowMove>, DbError> {
        if moved_claim_ids.is_empty() {
            return Ok(Vec::new());
        }
        let moves = sqlx::query_as::<_, WorkflowMove>(
            r#"
            WITH completed AS (
                SELECT w.id,
                       w.visibility::text AS before_visibility,
                       w.owner_group_id AS before_owner_group_id
                  FROM public.workflows w
                 WHERE w.visibility = 'public'
                   AND EXISTS (
                       SELECT 1
                         FROM public.edges e
                         JOIN public.claims c ON c.id = e.target_id
                        WHERE e.source_id = w.id
                          AND e.source_type = 'workflow' AND e.target_type = 'claim'
                          AND e.relationship = 'executes'
                          AND e.target_id = ANY($1)
                          AND btrim(c.properties->>'level') ~ '^[+]?0*[0-2]$')
                   AND NOT EXISTS (
                       SELECT 1
                         FROM public.edges e
                         JOIN public.claims c ON c.id = e.target_id
                        WHERE e.source_id = w.id
                          AND e.source_type = 'workflow' AND e.target_type = 'claim'
                          AND e.relationship = 'executes'
                          AND btrim(c.properties->>'level') ~ '^[+]?0*[0-2]$'
                          AND NOT (c.visibility = 'group' AND c.owner_group_id = $2))
                 ORDER BY w.id
                   FOR UPDATE OF w
            )
            UPDATE public.workflows w
               SET visibility = 'group', owner_group_id = $2
              FROM completed k
             WHERE w.id = k.id
            RETURNING w.id AS workflow_id, k.before_visibility, k.before_owner_group_id
            "#,
        )
        .bind(moved_claim_ids)
        .bind(target_group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        // Migration 219: a workflow endpoint contributes its row's tenancy to
        // an edge's meet. Since migration 368 the `workflows` trigger
        // `workflows_edges_inherit_tenancy` re-meets the moved rows' own edges
        // (`variant_of`, `AUTHORED`, `executes` onto a claim the plan leaves
        // public) as the UPDATE above runs; they are re-met here as well, on
        // this transaction, so the batch does not depend on the trigger being
        // armed. (A DECLARED edge is narrowed to its declaration and its meet,
        // migration 260; the batch's own re-meet over these rows reports it
        // for the plan's audit trail.)
        let moved: Vec<Uuid> = moves.iter().map(|m| m.workflow_id).collect();
        Self::recompute_boundary_meet_conn(conn, &moved).await?;
        Ok(moves)
    }

    /// Record the `workflows` rows an apply batch moved
    /// ([`Self::restrict_plan_workflows_conn`]) in the plan's audit trail: one
    /// `privatization_audit` row each, `kind = 'workflow'`,
    /// `action = 'item.apply'`, with the row's pre-image as the `before_*`
    /// pair and `('group', target_group_id)` as the `after_*` pair. Written on
    /// the batch's transaction, so a move and its record commit together.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn record_workflow_moves_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        actor_agent_id: Uuid,
        correlation_id: Option<&str>,
        moves: &[WorkflowMove],
        target_group_id: Uuid,
    ) -> Result<u64, DbError> {
        if moves.is_empty() {
            return Ok(0);
        }
        let ids: Vec<Uuid> = moves.iter().map(|m| m.workflow_id).collect();
        let visibilities: Vec<String> = moves.iter().map(|m| m.before_visibility.clone()).collect();
        let owners: Vec<Uuid> = moves.iter().map(|m| m.before_owner_group_id).collect();
        sqlx::query(
            r#"
            INSERT INTO public.privatization_audit
                   (plan_id, actor_agent_id, action, kind, entity_id,
                    before_visibility, before_owner_group_id,
                    after_visibility, after_owner_group_id, correlation_id)
            SELECT $1, $2, 'item.apply', 'workflow', m.id, m.v, m.o, 'group', $6, $7
              FROM unnest($3::uuid[], $4::text[], $5::uuid[]) AS m(id, v, o)
            "#,
        )
        .bind(plan_id)
        .bind(actor_agent_id)
        .bind(&ids)
        .bind(&visibilities)
        .bind(&owners)
        .bind(target_group_id)
        .bind(correlation_id)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Revert, the plan half: put every `workflows` row this plan moved back
    /// to the pre-image its `item.apply` audit row recorded, and record each
    /// restore (`kind = 'workflow'`, `action = 'item.revert'`). Returns how
    /// many rows it restored.
    ///
    /// The pre-image is the plan's FIRST `item.apply` record for the row (a
    /// row moves once per apply; a re-dispatched apply finds it no longer
    /// public). As [`Self::restore_claims_conn`] does for claims, only a row
    /// that still carries this plan's stamp, `('group', target_group_id)`, is
    /// restored; a row some later decision re-tenanted is left alone.
    ///
    /// A row also stays while ANY claim it executes (levels 0..2) is private
    /// NOW, whoever keeps it so and whether or not a plan has it as an item:
    /// the row would name a private step to every reader. It gets an
    /// `item.skip` audit row instead. The one exception is a claim the plan
    /// that MOVED the row recorded as private at its preview: the row was
    /// public over it before that plan.
    ///
    /// # A row an EARLIER revert left is restored here too
    ///
    /// Such a row has no revert of its own left to run: its plan is done. So
    /// this also takes the rows whose newest record under another plan is that
    /// `item.skip`, if they execute a claim this plan has just put back, and
    /// asks the same question of them. The pre-image is the other plan's, and
    /// so is the `item.revert` row, under this run's actor and correlation id.
    /// Both plans moved rows into the one `target_group_id` this run's
    /// dispatcher administers, and the other plan's revert was itself
    /// dispatched by an admin of it, so this carries out a decision already
    /// made and takes no new one.
    ///
    /// The revert handler calls this once its claims are all back (the batch
    /// that finds no `applied` item left), so an interrupted or aborted revert
    /// leaves the row private, never public over private claims.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn restore_plan_workflows_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        actor_agent_id: Uuid,
        correlation_id: Option<&str>,
        target_group_id: Uuid,
    ) -> Result<u64, DbError> {
        // Every row the statement below can put back is one of these. They are locked
        // before their links, as a plan edit locks them, and first and in short turns:
        // its `FOR UPDATE` would wait for one writer of a link after another.
        Self::lock_workflows_for_writes_conn(conn).await?;
        let rows: Vec<Uuid> = sqlx::query_scalar(
            r#"
            SELECT w.id FROM public.workflows w
             WHERE w.visibility = 'group' AND w.owner_group_id = $2
               AND (w.id IN (SELECT a.entity_id FROM public.privatization_audit a
                              WHERE a.plan_id = $1 AND a.kind = 'workflow'
                                AND a.action = 'item.apply')
                    OR w.id IN (SELECT e.source_id
                                  FROM public.edges e
                                  JOIN public.privatization_plan_items i
                                    ON i.plan_id = $1 AND i.kind = 'claim'
                                   AND i.entity_id = e.target_id AND i.state = 'reverted'
                                 WHERE e.source_type = 'workflow' AND e.target_type = 'claim'
                                   AND e.relationship = 'executes'))
             ORDER BY w.id
            "#,
        )
        .bind(plan_id)
        .bind(target_group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        crate::WorkflowRepository::lock_rows_for_audience_change(&mut *conn, &rows).await?;
        let kept = PlanKeptLink::standing(conn, &rows).await?;
        let others = PlanKeptLink::others(conn, &rows, &kept).await?;
        let restored: Vec<(Uuid, Uuid)> = sqlx::query_as(
            r#"
            WITH own AS (
                SELECT DISTINCT ON (a.entity_id)
                       a.plan_id, a.entity_id, a.before_visibility, a.before_owner_group_id
                  FROM public.privatization_audit a
                 WHERE a.plan_id = $1 AND a.kind = 'workflow' AND a.action = 'item.apply'
                   AND a.entity_id IS NOT NULL
                   AND a.before_visibility IS NOT NULL
                   AND a.before_owner_group_id IS NOT NULL
                 ORDER BY a.entity_id, a.id
            ), left_before AS (
                SELECT DISTINCT ON (a.entity_id)
                       a.plan_id, a.entity_id, a.before_visibility, a.before_owner_group_id
                  FROM public.privatization_audit a
                 WHERE a.plan_id <> $1 AND a.kind = 'workflow' AND a.action = 'item.apply'
                   AND a.before_visibility IS NOT NULL
                   AND a.before_owner_group_id IS NOT NULL
                   AND a.entity_id IN (
                       SELECT e.source_id
                         FROM public.edges e
                         JOIN public.privatization_plan_items i
                           ON i.plan_id = $1 AND i.kind = 'claim' AND i.entity_id = e.target_id
                          AND i.state = 'reverted'
                        WHERE e.source_type = 'workflow' AND e.target_type = 'claim'
                          AND e.relationship = 'executes')
                   AND a.entity_id NOT IN (SELECT o.entity_id FROM own o)
                   AND 'item.skip' = (
                       SELECT l.action FROM public.privatization_audit l
                        WHERE l.entity_id = a.entity_id AND l.kind = 'workflow'
                          AND l.plan_id = a.plan_id
                        ORDER BY l.id DESC
                        LIMIT 1)
                 ORDER BY a.entity_id, a.id DESC
            ), recorded AS (
                SELECT * FROM own UNION ALL SELECT * FROM left_before
            ), stamped AS (
                SELECT w.id, r.plan_id, r.before_visibility, r.before_owner_group_id,
                       EXISTS (
                           SELECT 1
                             FROM public.edges e
                             JOIN public.claims c ON c.id = e.target_id
                            WHERE e.source_id = w.id
                              AND e.source_type = 'workflow' AND e.target_type = 'claim'
                              AND e.relationship = 'executes'
                              AND btrim(c.properties->>'level') ~ '^[+]?0*[0-2]$'
                              AND c.visibility <> 'public'
                              AND NOT EXISTS (
                                  SELECT 1 FROM public.privatization_plan_items i
                                   WHERE i.plan_id = r.plan_id AND i.kind = 'claim'
                                     AND i.entity_id = c.id
                                     AND i.before_visibility <> 'public')) AS held
                  FROM public.workflows w
                  JOIN recorded r ON r.entity_id = w.id
                 WHERE w.visibility = 'group' AND w.owner_group_id = $2
                 ORDER BY w.id
                   FOR UPDATE OF w
            ), kept AS (
                INSERT INTO public.privatization_audit
                       (plan_id, actor_agent_id, action, kind, entity_id,
                        before_visibility, before_owner_group_id,
                        after_visibility, after_owner_group_id, correlation_id)
                SELECT $1, $3, 'item.skip', 'workflow', k.id, 'group', $2, 'group', $2, $4
                  FROM stamped k
                 WHERE k.held AND k.plan_id = $1
            ), restored AS (
                UPDATE public.workflows w
                   SET visibility = k.before_visibility,
                       owner_group_id = k.before_owner_group_id
                  FROM stamped k
                 WHERE w.id = k.id AND NOT k.held
                RETURNING w.id, k.plan_id, k.before_visibility, k.before_owner_group_id
            )
            INSERT INTO public.privatization_audit
                   (plan_id, actor_agent_id, action, kind, entity_id,
                    before_visibility, before_owner_group_id,
                    after_visibility, after_owner_group_id, correlation_id)
            SELECT r.plan_id, $3, 'item.revert', 'workflow', r.id, 'group', $2,
                   r.before_visibility, r.before_owner_group_id, $4
              FROM restored r
            RETURNING entity_id, plan_id
            "#,
        )
        .bind(plan_id)
        .bind(target_group_id)
        .bind(actor_agent_id)
        .bind(correlation_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        // Migration 219: the claims went back first, and their re-meet still
        // read these rows as private, so every edge on a restored row is re-met
        // now that the row is back (widening allowed, as for the claims'; a
        // DECLARED edge goes back on its declaration, migration 260, and is
        // recorded in the plan's audit trail).
        // Each row's own plan says which of its links were public. A link with
        // a group of its own is what it was ([`PlanKeptLink`]).
        let (rows, mut plans): (Vec<Uuid>, Vec<Uuid>) = restored.into_iter().unzip();
        plans.push(plan_id);
        let meet = Self::give_back_boundary_meet_conn(conn, &rows, &plans, target_group_id).await?;
        Self::record_edge_holds_conn(conn, plan_id, actor_agent_id, correlation_id, &meet.held)
            .await?;
        PlanKeptLink::settle(conn, &others, &meet.given).await?;
        PlanKeptLink::give_back(conn, &kept, &meet.given).await?;
        Ok(rows.len() as u64)
    }

    /// Lock one revert batch's claims and say which of them this plan's revert
    /// may put back.
    ///
    /// # The target group is not enough
    ///
    /// A row can leave the target group and come back to it by another
    /// decision: published and then moved by a second plan, or published and
    /// taken back by its owner. It then looks exactly like the row this plan
    /// moved, but this plan's pre-image is older than the decision that put it
    /// there. So a row is revertible only when the NEWEST decision about it is
    /// this plan's own move:
    ///
    /// * the newest `item.apply` or `item.reassign` record of the row, over
    ///   every plan, is this plan's. A move whose own plan has since reverted
    ///   it does not count: it is undone, and the move before it is the newest
    ///   again;
    /// * no plan that still stands has found the row already in the target
    ///   group since ([`SkipReason::AlreadyInTarget`], on its `item.skip`
    ///   record). That plan covers the row although it did not move it, until
    ///   it is `reverted`;
    /// * no publicize, share or narrow has named the row since that record
    ///   (`security_events`, which migration 396 lets only those acts write).
    ///
    /// # Which of two decisions came last
    ///
    /// Not a question for the clock: an act's event carries the start of ITS
    /// transaction, and one that opened before the batch may have decided after
    /// it. So the event carries a number, `details.audit_order` (migration
    /// 547), from the sequence that numbers `privatization_audit`. The act and
    /// the batch each draw theirs while they hold the claim's row lock, so the
    /// later decision about a claim has the larger number.
    ///
    /// An event written before 547 has no number. It is compared by time, and an
    /// act that opened at or after the batch's own start counts as later.
    ///
    /// A row with no record of a move by this plan is not revertible. A change
    /// of tenancy that leaves neither record (an operator's own SQL) is seen
    /// only when the row is no longer in the target group.
    ///
    /// Lock, then classify, for the reason
    /// [`Self::restrict_plan_items_conn`] gives.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn revertible_plan_items_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        claim_ids: &[Uuid],
        target_group_id: Uuid,
    ) -> Result<PlanItemReverts, DbError> {
        if claim_ids.is_empty() {
            return Ok(PlanItemReverts::default());
        }
        Self::lock_claims_in_id_order_conn(conn, claim_ids).await?;
        Self::classify_reverts_conn(conn, plan_id, claim_ids, target_group_id).await
    }

    /// The rule of [`Self::revertible_plan_items_conn`], without its locks: what
    /// a revert would do with the claims as they stand.
    async fn classify_reverts_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        claim_ids: &[Uuid],
        target_group_id: Uuid,
    ) -> Result<PlanItemReverts, DbError> {
        if claim_ids.is_empty() {
            return Ok(PlanItemReverts::default());
        }
        let acts = acts_cte("item");
        let decided_since = act_after("k.any", "newest");
        let sql = format!(
            "WITH item AS (SELECT unnest($3::uuid[]) AS id), {acts}
             SELECT u.id,
                    COALESCE({ROW_IN_TARGET}, false),
                    COALESCE(newest.plan_id = $1, false)
                    AND NOT {decided_since}
               FROM item u
               LEFT JOIN acts k ON k.id = u.id::text
               LEFT JOIN public.claims c ON c.id = u.id
               LEFT JOIN LATERAL (
                    SELECT a.plan_id, a.id, a.created_at
                      FROM public.privatization_audit a
                     WHERE a.entity_id = u.id AND a.kind = 'claim'
                       AND (({UNREVERTED_MOVE})
                            OR (a.action = 'item.skip'
                                AND EXISTS (
                                 SELECT 1 FROM public.privatization_plan_items i
                                   JOIN public.privatization_plans p ON p.id = i.plan_id
                                  WHERE i.plan_id = a.plan_id AND i.kind = 'claim'
                                    AND i.entity_id = a.entity_id AND i.error = $4
                                    AND p.state <> 'reverted')))
                     ORDER BY a.id DESC
                     LIMIT 1) newest ON true
              ORDER BY u.id"
        );
        let rows: Vec<(Uuid, bool, bool)> = sqlx::query_as(&sql)
            .bind(plan_id)
            .bind(target_group_id)
            .bind(claim_ids)
            .bind(SkipReason::AlreadyInTarget.text())
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        let mut out = PlanItemReverts::default();
        for (id, in_target, newest_is_ours) in rows {
            match (in_target, newest_is_ours) {
                (true, true) => out.revertible.push(id),
                (true, false) => out.decided_later.push(id),
                (false, _) => out.left_target.push(id),
            }
        }
        Ok(out)
    }

    /// Restore a batch of claims to the tenancy the freeze recorded.
    ///
    /// The revert batch passes the ids
    /// [`Self::revertible_plan_items_conn`] returned.
    ///
    /// The `before_visibility` / `before_owner_group_id` columns were read from
    /// `claims` in the same statement that wrote the item row
    /// ([`UnfilteredSelection::freeze_into`]), so this restores the state at
    /// SELECTION time rather than a value that has been round-tripping through
    /// Rust since.
    ///
    /// # IT RESTORES ONLY ROWS THAT STILL CARRY THIS PLAN'S STAMP
    ///
    /// `target_group_id` is not decoration and it is not an optimisation. The
    /// statement writes a SELECTION-TIME pre-image, and the only rows for which
    /// that pre-image is the right answer are the ones whose tenancy is still
    /// the one this plan wrote: `visibility = 'group'` and
    /// `owner_group_id = target_group_id`. A row that some other decision now
    /// owns — `privatization_one_active_per_group` is unique on
    /// `target_group_id`, not per claim, so a second plan against a different
    /// group is an ordinary thing to exist — is LEFT ALONE, and its tenancy is
    /// whatever that decision made it rather than whatever this plan saw before
    /// it. Fail-closed is the direction that matters here, because this is the
    /// one statement in the subsystem that can widen a row's tenancy.
    ///
    /// # It sets `epigraph.allow_declassify`, and that is the admin surface
    ///
    /// Migration 074's `claims_block_widening` refuses `group` → `public`
    /// unconditionally unless `epigraph.allow_declassify = 'yes'`, and its own
    /// comment names "the admin declassification surface" as the thing that sets
    /// it. This is that surface: a revert of a `restrict` plan is the ONE
    /// declassification the system performs, it is audited row by row, and it
    /// restores a value the database itself recorded rather than one a caller
    /// supplied.
    ///
    /// `SET LOCAL`, so the permission ends with the batch transaction. A session
    /// scope `SET` would leave it armed on a pooled connection for whatever ran
    /// next — the hazard [`Self::select`] documents for `statement_timeout`,
    /// with a far worse payload.
    ///
    /// # Claims only
    ///
    /// The `workflows` rows the apply moved with their plans (ruling R-98)
    /// are restored by [`Self::restore_plan_workflows_conn`], once every claim
    /// is back.
    ///
    /// **The sealed arm of that guard is NOT reachable from here and must not
    /// be.** It has no GUC override by design (sec F11), so a revert of a plan
    /// with a still-sealed item fails `42501` rather than producing a public row
    /// whose content is a stub. FINAL-PLAN ops-F13 requires the route to refuse
    /// such a plan with a 409 and a count BEFORE dispatch; this is the backstop.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn restore_claims_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        claim_ids: &[Uuid],
        target_group_id: Uuid,
    ) -> Result<u64, DbError> {
        if claim_ids.is_empty() {
            return Ok(0);
        }
        // Lock order: by id, as 206's publicize locks (backlog d1818fd0).
        Self::lock_claims_in_id_order_conn(conn, claim_ids).await?;
        sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        sqlx::query(
            r#"
            UPDATE public.claims c
               SET visibility = i.before_visibility,
                   owner_group_id = i.before_owner_group_id,
                   updated_at = now()
              FROM public.privatization_plan_items i
             WHERE i.plan_id = $1
               AND i.kind = 'claim'
               AND i.entity_id = ANY($2)
               AND c.id = i.entity_id
               AND c.visibility = 'group'
               AND c.owner_group_id = $3
               AND (c.visibility IS DISTINCT FROM i.before_visibility
                    OR c.owner_group_id IS DISTINCT FROM i.before_owner_group_id)
            "#,
        )
        .bind(plan_id)
        .bind(claim_ids)
        .bind(target_group_id)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Re-run the endpoint meet over every edge touching this batch.
    ///
    /// FINAL-PLAN §6.5.3: an edge is visible iff both endpoints are, so edge
    /// tenancy is the MEET of its endpoints' tenancies. Migration 066(b) applies
    /// it on write and cannot apply it here, because it is `BEFORE INSERT OR
    /// UPDATE OF source_id, target_id` and privatization changes neither.
    ///
    /// # Why this exists when 072's propagation trigger already recomputes edges
    ///
    /// The trigger carries `AND NOT (e.visibility = 'group' AND m.v = 'public')`
    /// — it narrows an edge and refuses to widen one. That is right for a
    /// stamping trigger and wrong for a REVERT, which must be able to return an
    /// edge between two restored-public claims to `public`. Without this
    /// statement a reverted plan leaves its boundary edges `group`-visible
    /// forever, which is a privatization that reports itself undone and is not.
    /// It is idempotent, so running it on the apply path too costs a scan and
    /// buys agreement between the two directions.
    ///
    /// # `ORDER BY e.id` (ops F12)
    ///
    /// In the `ep` CTE, exactly where §6.5.3 puts it. Migration 072's header is
    /// right that an `ORDER BY` inside a subquery of `UPDATE … FROM` is a
    /// planner hint rather than a guaranteed lock order — which is why the
    /// GLOBAL advisory lock in [`Self::begin_batch_conn`] is the actual control
    /// and this is the cheap agreement with it.
    ///
    /// # The `COALESCE(…, 'public')` on a missing endpoint
    ///
    /// Deliberate, and §6.5.3 states it: an edge pointing at a `frame`, `agent`,
    /// `paper` or `task` has no tenancy, contributes `public` to the meet, and
    /// must never BLOCK a privatization.
    ///
    /// # Two public endpoints: the SOURCE end's group for a workflow end (migration 413)
    ///
    /// An edge with a workflow end in `epigraph_edge_source_owned`'s scope
    /// (`workflow` -> claim | workflow, `claim` -> `workflow`) is owned by the
    /// owning group of its SOURCE end when both ends are public (migration
    /// 413, operator ruling 2026-12-06, option 1), as the INSERT stamps it; the
    /// world when that group is the world or the seed group. Every other
    /// both-public edge follows the rule below.
    ///
    /// # Two public endpoints: the SOURCE claim's group for a claim -> claim edge (migration 482)
    ///
    /// `epigraph_edge_claim_source_owner` gives the source claim's group, the
    /// one the INSERT stamps, or NULL when the world or the seed group owns the
    /// source; the rule below then decides. So an edge written before 482
    /// (its writer's) comes back from an apply and a revert as the source
    /// claim's group's.
    ///
    /// # Two public endpoints: the WRITER's edge again, or the world's (migration 120)
    ///
    /// Operator decision D8 owns an edge between a public claim and public
    /// evidence (and a link from a public claim no team owns) by its
    /// writer's group, and migration 120's `epigraph_edges_tenancy()` stamps it
    /// so at INSERT, recording the writer in `edges.writer_group_id`. The apply
    /// direction narrows such an edge to the meet (one endpoint is now private),
    /// and the writer is not in the meet. So on the way back, when both
    /// endpoints are public again, the owner is the RECORDED writer's group, as
    /// the INSERT stamped it: `epigraph_edge_writer_scope` holds for the
    /// endpoint types (the same predicate the trigger uses), the author record
    /// is set, and that group still exists (the column has no foreign key).
    /// Otherwise the owner is the world, as before: a legacy edge (no author
    /// record) and an out-of-scope edge (an agent, paper ... endpoint, which the
    /// trigger stamps world even when it records a writer) come back
    /// `('public', world)`. So apply then revert restores each of these
    /// tuples exactly. `writer_group_id` is read ONLY here: a re-point never
    /// recomputes an owner from it.
    ///
    /// # A DECLARED edge (migration 260)
    ///
    /// An edge whose tenancy its author declared (`('group', H)` between two
    /// public endpoints, kept by 072's no-widening arm; recorded in
    /// `edges.declared_owner_group_id` / `declared_co_owner_group_id`) is not
    /// derived, so it does not simply take the meet. Two bounds, in order:
    /// the edge is NEVER readable by a session that cannot read its
    /// endpoints' meet (an edge naming a private node discloses it), and,
    /// within that, it is readable only by a reader of its declaration:
    ///
    /// * meet `public` (a revert, or an endpoint this plan never moved): the
    ///   declared tuple exactly, co-owner included. A revert therefore gives
    ///   back what the author declared, not the world's edge;
    /// * meet `group`: the INTERSECTION of the declaration and the meet, so
    ///   the edge is readable only by a reader of both. When the groups
    ///   involved (declared owner, declared co-owner, meet owner, meet
    ///   co-owner) are at most two, that is owner H with the other group as
    ///   co-owner: owner and visibility unchanged, narrowed only.
    /// * more groups (`unmet`): no tuple expresses the intersection. This
    ///   statement binds the meet (a one-group meet G gives `(H, co G)`, a
    ///   two-group meet itself), and migration 470's guard on `edges` stores
    ///   the HOLD in its place: owner H, co-owner the reserved memberless
    ///   group, read by maintenance only. A row already held is skipped and
    ///   not counted in `updated`. (Before 470 the bound tuple was stored; a
    ///   role projection edge still takes it.) Reported `unmet` for an
    ///   operator; the record survives, so a later revert restores the
    ///   declaration. One plan has one target group, so a single restrict
    ///   and its revert never reach a two-group meet next to a declaration;
    ///   only a stacked state (a second plan, or a sibling path that already
    ///   re-tenanted an endpoint) does.
    ///
    /// The apply direction needs this too: the claims UPDATE's propagation
    /// trigger has already re-met the edge (re-owning it to the target)
    /// before this runs on the same transaction, and this statement puts the
    /// declaration back. Every declared edge kept off the meet is returned in
    /// [`BoundaryMeet::held`]; the callers that hold a plan record them in its
    /// audit trail ([`Self::record_edge_holds_conn`]).
    ///
    /// # The analyses, experiments and results of the moved claims
    ///
    /// An analysis carries the tenancy of the claims it concludes on (migration
    /// 472), an experiment its hypothesis's and a result its experiment's (426),
    /// so their edges to anything else moved too (migration 546). They are
    /// re-met with the claims' own.
    ///
    /// # Locks
    ///
    /// The declared edges are locked first, in id order
    /// ([`crate::DeclaredEdge::lock_touching`]), so the tuples are computed
    /// from the endpoints as any change those locks waited for left them.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn recompute_boundary_meet_conn(
        conn: &mut PgConnection,
        entity_ids: &[Uuid],
    ) -> Result<BoundaryMeet, DbError> {
        Self::remeet_conn(conn, entity_ids, None).await
    }

    /// [`Self::recompute_boundary_meet_conn`] for a plan's REVERT, which makes a
    /// link from a claim or a workflow to a claim or a workflow public only when
    ///
    /// * one of `plan_ids` owes it ([`owed`]): it recorded the link as public when
    ///   it moved an end of it ([`Self::record_public_links_conn`]) and the target
    ///   has not been taken back since, or the team that owns the link has
    ///   published the other end since; or
    /// * the group that would own the public link (its source's, migrations 413
    ///   and 482) is the plan's own `target_group_id`, whose admin dispatched
    ///   the revert, the personal group of whoever stated the link, or the world.
    ///
    /// Either way the link takes the meet of its two ends as they stand now, so
    /// it stays private while anything keeps one of them private.
    ///
    /// Any other link keeps the tuple it has. This is the question
    /// `edges_tenancy_source_link_hold` (migration 546) asks of a publish; a
    /// plan's job names no principal there, so it is asked here. A plan applied
    /// before the record existed gives back only the links of the second kind.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn give_back_boundary_meet_conn(
        conn: &mut PgConnection,
        entity_ids: &[Uuid],
        plan_ids: &[Uuid],
        target_group_id: Uuid,
    ) -> Result<BoundaryMeet, DbError> {
        Self::remeet_conn(conn, entity_ids, Some((plan_ids, target_group_id))).await
    }

    /// The statement of both. `give_back` is `(plans, target group)` on a revert.
    async fn remeet_conn(
        conn: &mut PgConnection,
        entity_ids: &[Uuid],
        give_back: Option<(&[Uuid], Uuid)>,
    ) -> Result<BoundaryMeet, DbError> {
        if entity_ids.is_empty() {
            return Ok(BoundaryMeet::default());
        }
        let followers: Vec<Uuid> = sqlx::query_scalar(
            "SELECT a.id FROM public.analyses a WHERE a.concluded_claim_ids && $1 \
             UNION ALL \
             SELECT x.id FROM public.experiments x WHERE x.hypothesis_id = ANY($1) \
             UNION ALL \
             SELECT r.id FROM public.experiment_results r \
               JOIN public.experiments x ON x.id = r.experiment_id \
              WHERE x.hypothesis_id = ANY($1)",
        )
        .bind(entity_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        let entity_ids = [entity_ids, &followers].concat();
        let entity_ids = entity_ids.as_slice();
        crate::DeclaredEdge::lock_touching(&mut *conn, entity_ids).await?;
        let (acts, owed) = (acts_cte("ends"), owed("l.target_owner", "l.owner"));
        let sql = format!(
            r#"
            WITH ep AS (
              SELECT e.id,
                     e.declared_owner_group_id AS dg,
                     e.declared_co_owner_group_id AS dco,
                     COALESCE(s.v, 'public')::text AS sv,
                     COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                     COALESCE(t.v, 'public')::text AS tv,
                     COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                     CASE WHEN public.epigraph_edge_source_owned(e.source_type, e.target_type)
                          THEN NULLIF(NULLIF(s.g, '00000000-0000-0000-0000-000000000000'::uuid),
                                      '00000000-0000-0000-0000-00000000dead'::uuid)
                          WHEN public.epigraph_edge_claim_source_owner(
                                   e.source_type, e.target_type, s.g) IS NOT NULL
                          THEN public.epigraph_edge_claim_source_owner(
                                   e.source_type, e.target_type, s.g)
                          WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                               AND EXISTS (SELECT 1 FROM public.groups wg
                                            WHERE wg.id = e.writer_group_id)
                          THEN e.writer_group_id END AS wg
                FROM public.edges e
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
               WHERE e.source_id = ANY($1) OR e.target_id = ANY($1)
               ORDER BY e.id
            ), meet AS (
              SELECT ep.id, ep.dg, ep.dco,
                     (CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                           THEN 'public' ELSE 'group' END)::varchar(16) AS v,
                     CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                               THEN COALESCE(ep.wg,
                                             '00000000-0000-0000-0000-000000000000'::uuid)
                          WHEN ep.sv = 'public' THEN ep.tg
                          ELSE ep.sg END AS g,
                     CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                               THEN ep.tg ELSE NULL END AS co
                FROM ep
            ), decided AS (
              -- A derived edge (no declaration) takes the meet. A declared one
              -- keeps ('group', declared owner) and takes as co-owner the one
              -- other group the declaration and the meet name, if there is
              -- exactly one (the intersection). More than one is `unmet`: 470's
              -- guard HOLDS the edge in place of the tuple bound here, which is
              -- the MEET's bound (readers of the tuple are a subset of the
              -- meet's only when the tuple names every group the meet names):
              -- a one-group meet G gives (declared owner, co G); a two-group
              -- meet gives the meet, the declared owner first when it is one
              -- of the two.
              SELECT m.id, m.dg,
                     m.v AS mv, m.g AS mg, m.co AS mco,
                     CASE WHEN m.dg IS NULL THEN m.v
                          ELSE 'group'::varchar(16) END AS v,
                     CASE WHEN m.dg IS NULL THEN m.g
                          WHEN cardinality(x.others) <= 1 THEN m.dg
                          WHEN m.co IS NULL OR m.dg = m.co THEN m.dg
                          ELSE m.g END AS g,
                     CASE WHEN m.dg IS NULL THEN m.co
                          WHEN cardinality(x.others) = 0 THEN NULL
                          WHEN cardinality(x.others) = 1 THEN x.others[1]
                          WHEN m.co IS NULL OR m.dg = m.co THEN m.g
                          ELSE m.co END AS co,
                     (m.dg IS NOT NULL AND cardinality(x.others) > 1) AS unmet
                FROM meet m
                CROSS JOIN LATERAL (
                  SELECT COALESCE(array_agg(DISTINCT u.o)
                                    FILTER (WHERE u.o IS NOT NULL AND u.o <> m.dg),
                                  '{{}}'::uuid[]) AS others
                    FROM unnest(CASE WHEN m.v = 'group' THEN ARRAY[m.dco, m.g, m.co]
                                     ELSE ARRAY[m.dco] END) AS u(o)
                ) x
            ), closed AS MATERIALIZED (
              -- The links a revert has to ask about (the `upd` arm's question).
              SELECT e.id, e.source_type, e.source_id, e.target_type, e.target_id,
                     d.g AS owner, n.g AS target_owner
                FROM decided d
                JOIN public.edges e ON e.id = d.id
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) n
               WHERE $2::uuid[] IS NOT NULL
                 AND e.visibility = 'group' AND d.v = 'public'
                 AND e.source_type IN ('claim', 'workflow')
                 AND e.target_type IN ('claim', 'workflow')
            ), ends AS MATERIALIZED (
              SELECT source_type AS kind, source_id AS id FROM closed
              UNION SELECT target_type, target_id FROM closed
            ), {acts}, moved AS MATERIALIZED (
              SELECT DISTINCT ON (h.kind, h.id, a.plan_id)
                     h.kind, h.id AS end_id, a.plan_id, a.id, a.created_at
                FROM ends h
                JOIN public.privatization_audit a
                  ON a.entity_id = h.id AND a.kind = h.kind AND a.plan_id = ANY($2)
                 AND a.action IN ('item.apply', 'item.reassign')
               ORDER BY h.kind, h.id, a.plan_id, a.id DESC
            ), given AS MATERIALIZED (
              SELECT l.id
                FROM closed l
                JOIN public.privatization_audit a
                  ON a.entity_id = l.id AND a.kind = 'edge' AND a.plan_id = ANY($2)
                 AND a.action IN ('edge.apply', 'edge.found')
                JOIN LATERAL (
                     SELECT 'source' AS side, v.* FROM moved v
                      WHERE (v.kind, v.end_id) = (l.source_type, l.source_id)
                     UNION ALL
                     SELECT 'target', v.* FROM moved v
                      WHERE (v.kind, v.end_id) = (l.target_type, l.target_id)) m
                  ON m.plan_id = a.plan_id
                LEFT JOIN acts s ON s.id = l.source_id::text
                LEFT JOIN acts t ON t.id = l.target_id::text
               WHERE {owed}
            ), upd AS (
              UPDATE public.edges e
                 SET visibility = d.v, owner_group_id = d.g, co_owner_group_id = d.co
                FROM decided d
               WHERE d.id = e.id
                 AND d.g IS NOT NULL
                 AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                     IS DISTINCT FROM (d.v, d.g, d.co)
                 AND NOT ($2::uuid[] IS NOT NULL
                          AND e.visibility = 'group' AND d.v = 'public'
                          AND e.source_type IN ('claim', 'workflow')
                          AND e.target_type IN ('claim', 'workflow')
                          AND d.g <> '00000000-0000-0000-0000-000000000000'::uuid
                          AND d.g IS DISTINCT FROM $3
                          AND d.g IS DISTINCT FROM e.writer_group_id
                          AND e.id NOT IN (SELECT id FROM given))
              RETURNING e.id
            ), held AS (
              SELECT d.id, d.mv::text AS mv, d.unmet
                FROM decided d
               WHERE d.dg IS NOT NULL
                 AND (d.unmet
                      OR (d.v, d.g, d.co) IS DISTINCT FROM (d.mv, d.mg, d.mco))
            )
            SELECT (SELECT count(*) FROM upd),
                   ARRAY(SELECT h.id FROM held h ORDER BY h.id),
                   ARRAY(SELECT h.mv FROM held h ORDER BY h.id),
                   ARRAY(SELECT h.unmet FROM held h ORDER BY h.id),
                   ARRAY(SELECT DISTINCT g.id FROM given g ORDER BY g.id)
            "#
        );
        #[allow(clippy::type_complexity)]
        let (updated, held_ids, held_meet, held_unmet, given): (
            i64,
            Vec<Uuid>,
            Vec<String>,
            Vec<bool>,
            Vec<Uuid>,
        ) = sqlx::query_as(&sql)
            .bind(entity_ids)
            .bind(give_back.map(|(plans, _)| plans))
            .bind(give_back.map(|(_, group)| group))
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        let held = held_ids
            .into_iter()
            .zip(held_meet)
            .zip(held_unmet)
            .map(|((edge_id, meet_visibility), unmet)| HeldEdge {
                edge_id,
                meet_visibility,
                unmet,
            })
            .collect();
        Ok(BoundaryMeet {
            updated: u64::try_from(updated).unwrap_or(0),
            held,
            given,
        })
    }

    /// The links between claims and workflows that touch `claim_ids`, or a public
    /// `workflows` row executing one of them: every link an apply batch over
    /// these claims can move, and whether the plan's revert gives it back. Read
    /// under the batch's locks, before its first write. A declared link is not
    /// one of them.
    ///
    /// A public link is given back. So is a private one that another plan owes
    /// ([`owed`]): that plan recorded the link, and its move of one end is still
    /// the newest decision about that end. The newest decision is told as
    /// [`Self::revertible_plan_items_conn`] tells it, but for a plan that only
    /// found the end already in its group: that one moved nothing, so the end
    /// is still private because of the move. This plan then records the link as
    /// well, so whichever of the two is reverted last gives it back.
    ///
    /// A plan may have taken an end from another plan. The team whose publish counts
    /// is the one the end returns to when every plan that holds it is undone
    /// (`returns_to`): the owner before the first move since the last act on it.
    /// An end that returns to a group's own is not asked about: it was private
    /// without a plan, so no publish of the other end stated the link.
    /// (An act after the newest move is after the first one too, so `decided_since`
    /// adds something only for acts without a number, which are compared by time.)
    ///
    /// (`n.v = 'group'` answers for an end that an operator's own SQL made public:
    /// that leaves no record, where a publish is a later act and a revert ends the
    /// move.)
    ///
    /// (This plan's own earlier batch is not asked: its record of the link already
    /// decides this plan's revert, so asking would only name a second row
    /// `edge.apply` instead of `edge.found`.)
    ///
    /// # Locks
    ///
    /// The caller has locked the claims, then `edges`. Here the links, in id order: a
    /// publish of a link's other end that is under way is waited for, and then read. `FOR SHARE` is enough for that; a
    /// stronger lock would wait for evidence written for a link this batch leaves,
    /// and one it moves is upgraded by that write (see the `plan_kept_link` module).
    /// (A transaction that publishes with several statements, a high link id first,
    /// can make the batch reach its lock timeout: nothing is written, and the plan
    /// is dispatched again.)
    async fn plan_links_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        claim_ids: &[Uuid],
    ) -> Result<Vec<PlanLink>, DbError> {
        let mut links: Vec<PlanLink> = sqlx::query_as(
            r#"
            WITH ends AS (
                SELECT unnest($1::uuid[]) AS id
                UNION
                SELECT w.id
                  FROM public.edges e
                  JOIN public.workflows w ON w.id = e.source_id AND w.visibility = 'public'
                 WHERE e.source_type = 'workflow' AND e.target_type = 'claim'
                   AND e.relationship = 'executes' AND e.target_id = ANY($1)
            )
            SELECT e.id AS edge_id, e.visibility::text AS visibility,
                   e.visibility = 'public' AS owed
              FROM public.edges e
             WHERE e.id IN (SELECT x.id FROM ends JOIN public.edges x ON x.source_id = ends.id
                            UNION ALL
                            SELECT x.id FROM ends JOIN public.edges x ON x.target_id = ends.id)
               AND e.declared_owner_group_id IS NULL
               AND e.source_type IN ('claim', 'workflow')
               AND e.target_type IN ('claim', 'workflow')
             ORDER BY e.id
               FOR SHARE OF e
            "#,
        )
        .bind(claim_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        let private: Vec<Uuid> = links
            .iter()
            .filter(|l| !l.owed)
            .map(|l| l.edge_id)
            .collect();
        if private.is_empty() {
            return Ok(links);
        }
        let (acts, owed) = (
            acts_cte("ends"),
            owed("COALESCE(o.returns_to, n.g)", "m.returns_to"),
        );
        let decided_since = act_after("k.any", "newest");
        let decided_before = act_after("k.any", "a");
        let sql = format!(
            r#"
            WITH link AS MATERIALIZED (
                SELECT e.id, e.source_type, e.source_id, e.target_type, e.target_id
                  FROM public.edges e WHERE e.id = ANY($1)
            ), ends AS MATERIALIZED (
                SELECT source_type AS kind, source_id AS id FROM link
                UNION
                SELECT target_type, target_id FROM link
            ), {acts}, moved AS MATERIALIZED (
                SELECT h.kind, h.id AS end_id, newest.plan_id, newest.id, newest.created_at,
                       first.before_owner_group_id AS returns_to
                  FROM ends h
                  LEFT JOIN acts k ON k.id = h.id::text
                 CROSS JOIN LATERAL (
                       SELECT a.plan_id, a.id, a.created_at
                         FROM public.privatization_audit a
                        WHERE a.entity_id = h.id AND a.kind = h.kind
                          AND {UNREVERTED_MOVE}
                        ORDER BY a.id DESC
                        LIMIT 1) newest
                 CROSS JOIN LATERAL (
                       SELECT a.before_visibility, a.before_owner_group_id
                         FROM public.privatization_audit a
                        WHERE a.entity_id = h.id AND a.kind = h.kind
                          AND {UNREVERTED_MOVE} AND NOT {decided_before}
                        ORDER BY a.id
                        LIMIT 1) first
                  JOIN public.privatization_plans p ON p.id = newest.plan_id
                 CROSS JOIN LATERAL public.epigraph_node_tenancy(h.id, h.kind) n
                 WHERE newest.plan_id <> $2
                   AND n.v = 'group' AND n.g = p.target_group_id
                   AND first.before_visibility = 'public'
                   AND NOT {decided_since}
            )
            SELECT DISTINCT l.id
              FROM link l
              JOIN LATERAL (
                   SELECT 'source' AS side, v.* FROM moved v
                    WHERE (v.kind, v.end_id) = (l.source_type, l.source_id)
                   UNION ALL
                   SELECT 'target', v.* FROM moved v
                    WHERE (v.kind, v.end_id) = (l.target_type, l.target_id)) m ON true
              JOIN public.privatization_audit a
                ON a.entity_id = l.id AND a.kind = 'edge' AND a.plan_id = m.plan_id
               AND a.action IN ('edge.apply', 'edge.found')
             CROSS JOIN LATERAL public.epigraph_node_tenancy(l.target_id, l.target_type) n
              LEFT JOIN moved o ON (o.kind, o.end_id) = (l.target_type, l.target_id)
              LEFT JOIN acts s ON s.id = l.source_id::text
              LEFT JOIN acts t ON t.id = l.target_id::text
             WHERE {owed}
            "#
        );
        let owed: HashSet<Uuid> = sqlx::query_scalar(&sql)
            .bind(&private)
            .bind(plan_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?
            .into_iter()
            .collect();
        for link in &mut links {
            link.owed |= owed.contains(&link.edge_id);
        }
        Ok(links)
    }

    /// Record, in the plan's audit trail, the `links` ([`PlanItemMoves::links`])
    /// that are private once the batch has moved `moved_ids` (claims and
    /// `workflows` rows): one row each, `kind = 'edge'`, with the visibility the
    /// link had. Action `edge.apply` for a link the plan's revert gives back,
    /// `edge.found` for one the batch found private and nobody owed. The revert
    /// and later plans read them ([`Self::give_back_boundary_meet_conn`]); the
    /// audit page shows only links found public ([`Self::load_audit_conn`]). The
    /// owner columns stay NULL, for [`Self::record_edge_holds_conn`]'s reason.
    /// Written on the batch's transaction.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn record_public_links_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        actor_agent_id: Uuid,
        correlation_id: Option<&str>,
        links: &[PlanLink],
        moved_ids: &[Uuid],
    ) -> Result<u64, DbError> {
        if links.is_empty() || moved_ids.is_empty() {
            return Ok(0);
        }
        let ids: Vec<Uuid> = links.iter().map(|l| l.edge_id).collect();
        let before: Vec<&str> = links.iter().map(|l| l.visibility.as_str()).collect();
        let owed: Vec<bool> = links.iter().map(|l| l.owed).collect();
        sqlx::query(
            r#"
            INSERT INTO public.privatization_audit
                   (plan_id, actor_agent_id, action, kind, entity_id,
                    before_visibility, after_visibility, correlation_id)
            SELECT $1, $2, CASE WHEN l.owed THEN 'edge.apply' ELSE 'edge.found' END,
                   'edge', e.id, l.before, 'group', $5
              FROM unnest($3::uuid[], $6::text[], $7::bool[]) AS l(id, before, owed)
              JOIN public.edges e ON e.id = l.id
             WHERE e.visibility = 'group'
               AND (e.source_id = ANY($4) OR e.target_id = ANY($4))
             ORDER BY e.id
            "#,
        )
        .bind(plan_id)
        .bind(actor_agent_id)
        .bind(ids)
        .bind(moved_ids)
        .bind(correlation_id)
        .bind(before)
        .bind(owed)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Record, in a plan's audit trail, the declared edges a re-meet kept off
    /// their endpoints' meet ([`Self::recompute_boundary_meet_conn`]): one
    /// `privatization_audit` row each, `kind = 'edge'`, action `edge.hold`
    /// (owner and visibility kept, narrowed to the intersection or put back
    /// on the declaration) or `edge.unmet` (the declaration and the meet name
    /// more groups than one tuple expresses: the edge is held, read by
    /// maintenance only, until its endpoints make room; migration 470).
    /// `before_visibility` is what the meet alone would have written,
    /// `after_visibility` what the edge has (`group`). The owner columns are left NULL: an entity row is
    /// readable by the target group's admins (083), who need not read the
    /// declaring group's edge. A link whose declaration the job itself recorded
    /// ([`PlanKeptLink`]) is not one of them. Written on the caller's transaction.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn record_edge_holds_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        actor_agent_id: Uuid,
        correlation_id: Option<&str>,
        held: &[HeldEdge],
    ) -> Result<u64, DbError> {
        if held.is_empty() {
            return Ok(0);
        }
        let ids: Vec<Uuid> = held.iter().map(|h| h.edge_id).collect();
        let meets: Vec<String> = held.iter().map(|h| h.meet_visibility.clone()).collect();
        let unmet: Vec<bool> = held.iter().map(|h| h.unmet).collect();
        sqlx::query(
            r#"
            INSERT INTO public.privatization_audit
                   (plan_id, actor_agent_id, action, kind, entity_id,
                    before_visibility, after_visibility, correlation_id)
            SELECT $1, $2,
                   CASE WHEN h.unmet THEN 'edge.unmet' ELSE 'edge.hold' END,
                   'edge', h.id, h.mv, 'group', $6
              FROM unnest($3::uuid[], $4::text[], $5::bool[]) AS h(id, mv, unmet)
             WHERE NOT EXISTS (SELECT 1 FROM public.plan_kept_links k WHERE k.edge_id = h.id)
            "#,
        )
        .bind(plan_id)
        .bind(actor_agent_id)
        .bind(&ids)
        .bind(&meets)
        .bind(&unmet)
        .bind(correlation_id)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// How many of a `mode='seal'` plan's items are still sealed (ops F13).
    ///
    /// FINAL-PLAN §6.5.5 permits `revert` on a `mode='seal'` plan once every
    /// item is unsealed, and requires a `409` carrying this count otherwise.
    ///
    /// # THE `mode = 'seal'` PREDICATE IS THE WHOLE CORRECTNESS OF THIS COUNT
    ///
    /// `claim_encryption` is migration 060's table and belongs to the
    /// pre-existing encrypted-subgraph feature, which writes it from the
    /// ordinary claims surface and has nothing to do with D4 seal mode. Counting
    /// every encryption row joined to the plan's items would therefore refuse
    /// the revert of a `restrict` plan whose frozen set happens to contain an
    /// already-encrypted claim — a plan that sealed nothing, and whose full
    /// reversibility is the property §6.5.4 puts the most weight on. Nothing in
    /// the selection path filters such a claim out: `resolve_seeds` accepts any
    /// id, and the closure and the content-lineage hull both run under the
    /// bypass viewer.
    ///
    /// So the count is scoped to seal-mode plans. What is still NOT shipped is
    /// the seal path that could make it non-zero through the product — `seal`
    /// is PR-21's and `routes/privatization.rs::create_plan` returns `501` for
    /// it; `crates/epigraph-privacy` now supplies the encryptor, but nothing
    /// carries its output into these tables yet — so this
    /// returns 0 for every plan the ROUTE can create today. It is here so that
    /// the refusal arrives with the seal mode rather than after it.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn sealed_item_count_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<i64, DbError> {
        sqlx::query_scalar::<_, i64>(
            r#"
            SELECT count(*)
              FROM public.claim_encryption ce
              JOIN public.privatization_plan_items i
                ON i.entity_id = ce.claim_id AND i.kind = 'claim'
              JOIN public.privatization_plans p
                ON p.id = i.plan_id AND p.mode = 'seal'
             WHERE i.plan_id = $1
            "#,
        )
        .bind(plan_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    // =====================================================================
    // SEAL — the two-phase, client-driven ceremony (§6.5.6).
    //
    // THE SERVER NEVER HOLDS A KEY. Nothing below encrypts, decrypts or
    // derives; it serves plaintext to a key-holding admin, accepts ciphertext
    // back, and performs the §6.5.4 mutation. Every function here runs on the
    // MAINTENANCE connection, because the manifest must not be viewer-filtered
    // (a filtered manifest yields a partial commit, which §6.5.6 forbids) and
    // because the mutation writes rows whose RLS `WITH CHECK` the app role
    // cannot satisfy.
    // =====================================================================

    /// The group's `active` key epoch, or `None`.
    ///
    /// Seal binds every ciphertext to one epoch through
    /// `claim_encryption_epoch_fkey (group_id, epoch)`, and a group with no
    /// active epoch cannot be sealed into at all — which is a refusal, not a
    /// default. Returning `Option` rather than defaulting to `0` is the whole
    /// point: epoch `0` is a legal epoch, so a silent default would bind
    /// ciphertext to a key nobody rotated into.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn active_epoch_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
    ) -> Result<Option<i32>, DbError> {
        sqlx::query_scalar::<_, i32>(
            r"
            SELECT e.epoch
              FROM public.group_key_epochs e
             WHERE e.group_id = $1 AND e.status = 'active'
             ORDER BY e.epoch DESC
             LIMIT 1
            ",
        )
        .bind(group_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Whether `epoch` is the group's ACTIVE key epoch, holding its row
    /// `FOR SHARE` until the caller's transaction ends.
    ///
    /// The seal commit asks this about the epoch the CLIENT encrypted under,
    /// after its claim locks. A rotation retires the row with an UPDATE, so it
    /// either committed first (the locking read re-checks `status` on the newest
    /// version and answers `false`) or waits until the ciphertext is stored under
    /// the epoch it was made with. A rotation takes no claim lock, so the order
    /// claims, then epoch, cannot form a cycle with it.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault, a lock timeout included.
    pub async fn epoch_is_active_for_share_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        epoch: i32,
    ) -> Result<bool, DbError> {
        sqlx::query_scalar::<_, i32>(
            r"
            SELECT e.epoch
              FROM public.group_key_epochs e
             WHERE e.group_id = $1 AND e.epoch = $2 AND e.status = 'active'
               FOR SHARE OF e
            ",
        )
        .bind(group_id)
        .bind(epoch)
        .fetch_optional(&mut *conn)
        .await
        .map(|row| row.is_some())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Lock the claims of a seal-commit `FOR UPDATE`, in ascending id order.
    ///
    /// Stronger than [`Self::lock_claims_in_id_order_conn`] on purpose: an
    /// INSERT into `evidence` takes `FOR KEY SHARE` on its claim (the foreign
    /// key), which only `FOR UPDATE` waits for. So once this returns, every
    /// evidence row another session was adding is committed and visible to the
    /// next statement, and no session can add one until the seal ends.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault, a lock timeout included.
    pub async fn lock_claims_for_seal_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
    ) -> Result<(), DbError> {
        sqlx::query(
            "SELECT 1 FROM public.claims c WHERE c.id = ANY($1) \
              ORDER BY c.id FOR UPDATE OF c",
        )
        .bind(claim_ids)
        .execute(&mut *conn)
        .await
        .map(|_| ())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// The plan's claims that were sealed under an approved plan of the same
    /// target group, ordered.
    ///
    /// Read off `privatization_audit`, which is append-only, rather than off
    /// `claim_encryption`: a re-seal opens a claim before it seals it again, and
    /// in between the audit row is the only record that the claim's seal was
    /// ever approved. The plan's expiry applies to acting on a preview; for
    /// these claims the act already happened.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn previously_sealed_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar::<_, Uuid>(
            r"
            SELECT i.entity_id
              FROM public.privatization_plan_items i
              JOIN public.privatization_plans p ON p.id = i.plan_id
             WHERE i.plan_id = $1 AND i.kind = 'claim'
               AND EXISTS (SELECT 1
                             FROM public.privatization_audit a
                             JOIN public.privatization_plans s ON s.id = a.plan_id
                            WHERE a.entity_id = i.entity_id
                              AND a.action = 'item.seal'
                              AND s.target_group_id = p.target_group_id)
             ORDER BY i.entity_id
            ",
        )
        .bind(plan_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Whether every one of `claim_ids` is already sealed for this group at
    /// this epoch, which is what a re-delivered seal-commit finds.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn all_sealed_at_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        epoch: i32,
        claim_ids: &[Uuid],
    ) -> Result<bool, DbError> {
        sqlx::query_scalar::<_, bool>(
            r"
            SELECT count(*) = cardinality($3::uuid[])
              FROM public.claim_encryption ce
             WHERE ce.group_id = $1 AND ce.epoch = $2 AND ce.claim_id = ANY($3)
            ",
        )
        .bind(group_id)
        .bind(epoch)
        .bind(claim_ids)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// One page of a plan's SEAL MANIFEST: the plaintext §6.5.4 TCB.
    ///
    /// # This is the one response in the system that discloses plaintext the
    /// caller may not otherwise read, and it is deliberately not filtered
    ///
    /// §6.5.6 step 1 says so, and the reason is structural rather than a
    /// convenience: a manifest narrowed to what the actor can read yields a
    /// commit that covers only the rows the actor could see, and a commit that
    /// covers a subset of the TCB is the partial seal §6.5.4 forbids. The
    /// authority for the disclosure is §6.6's three conditions, checked in the
    /// route, plus the dual `security_events` / `privatization_audit` log the
    /// route writes — not a predicate here.
    ///
    /// `viewer` is nonetheless a real parameter and its marker is a real marker:
    /// a bypass viewer renders it to nothing, and a `Scoped` viewer passed here
    /// by mistake NARROWS the page rather than widening it. The failure
    /// direction is a manifest that is too small, which the commit's
    /// completeness check refuses loudly, rather than one that is too large,
    /// which nothing would catch.
    ///
    /// # Only the items the plan's target group still owns
    ///
    /// The item set is frozen when the plan is created, but a claim's owner
    /// can change after the plan is applied (an operator re-own, or another
    /// group's restrict plan whose frozen set overlaps: its apply moves a row
    /// whatever group holds it). The disclosure is authorised for the TARGET
    /// group's admins, over the TARGET group's rows, so a frozen item another
    /// group owns now is not served: its plaintext is that group's, and a seal
    /// of it would put it under the wrong group's key, which
    /// [`Self::seal_claims_conn`] refuses. Its version and evidence rows are
    /// read for the served heads only, so they are not served either.
    ///
    /// # Paging is keyset, on `claims.id`
    ///
    /// `only`, when given, serves those of the plan's claims and no others.
    ///
    /// `after` is exclusive. An OFFSET page over a set that a concurrent seal is
    /// mutating skips rows; a keyset page over an immutable frozen item set does
    /// not.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn seal_manifest_page_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        plan_id: Uuid,
        after: Option<Uuid>,
        limit: i64,
        only: Option<&[Uuid]>,
        signer: Option<crate::repos::EdgeSigningKey<'_>>,
    ) -> Result<Vec<SealManifestItem>, DbError> {
        let sql = viewer.splice(
            r"
            SELECT c.id, c.content, c.labels, c.properties
              FROM public.claims c
              JOIN public.privatization_plan_items i
                ON i.entity_id = c.id AND i.kind = 'claim'
              JOIN public.privatization_plans p ON p.id = i.plan_id
             WHERE i.plan_id = $1
               AND ($2::uuid IS NULL OR c.id > $2)
               AND c.owner_group_id = p.target_group_id
               AND ($4::uuid[] IS NULL OR c.id = ANY($4))
               /* {VISIBILITY:c} */
             ORDER BY c.id
             LIMIT $3
            ",
            5,
        );
        let mut query = sqlx::query_as::<_, SealManifestHead>(&sql)
            .bind(plan_id)
            .bind(after)
            .bind(limit)
            .bind(only);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        let heads = query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        Self::seal_manifest_items_conn(conn, heads, "", signer).await
    }

    /// The same rows a manifest page serves for `claim_ids`, read again by the
    /// seal-commit, ordered by claim id.
    ///
    /// Call it after [`Self::lock_claims_for_seal_conn`]. The version and
    /// evidence rows are locked `FOR NO KEY UPDATE` here, so what this returns is
    /// what [`Self::seal_claims_conn`] then replaces: the commit compares it with
    /// what the client encrypted, and nothing can change in between.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault, a lock timeout included.
    pub async fn seal_commit_rows_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        signer: Option<crate::repos::EdgeSigningKey<'_>>,
    ) -> Result<Vec<SealManifestItem>, DbError> {
        let heads = sqlx::query_as::<_, SealManifestHead>(
            "SELECT c.id, c.content, c.labels, c.properties \
               FROM public.claims c WHERE c.id = ANY($1) ORDER BY c.id",
        )
        .bind(claim_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Self::seal_manifest_items_conn(conn, heads, "FOR NO KEY UPDATE", signer).await
    }

    /// [`seal_ledger::ledger_proof_refusal_conn`] as an error.
    async fn require_ledger_proof_conn(
        conn: &mut PgConnection,
        claim_ids: &[Uuid],
        signer: Option<crate::repos::EdgeSigningKey<'_>>,
    ) -> Result<(), DbError> {
        match seal_ledger::ledger_proof_refusal_conn(conn, claim_ids, signer).await? {
            None => Ok(()),
            Some(message) => Err(DbError::Refused {
                kind: crate::errors::RefusalKind::State,
                message,
            }),
        }
    }

    /// Add the version, evidence and provenance-ledger rows to `heads`, the last
    /// inside the claim's `properties`, signed by `signer`
    /// ([`crate::repos::seal_ledger`]). `lock` is a row-locking
    /// clause, or empty; one body serves the manifest and the commit so the two
    /// cannot come to describe different sets of columns.
    async fn seal_manifest_items_conn(
        conn: &mut PgConnection,
        heads: Vec<SealManifestHead>,
        lock: &'static str,
        signer: Option<crate::repos::EdgeSigningKey<'_>>,
    ) -> Result<Vec<SealManifestItem>, DbError> {
        if heads.is_empty() {
            return Ok(Vec::new());
        }
        let claim_ids: Vec<Uuid> = heads.iter().map(|(id, ..)| *id).collect();
        let (lock_versions, lock_evidence) = if lock.is_empty() {
            (String::new(), String::new())
        } else {
            (format!("{lock} OF v"), format!("{lock} OF e"))
        };

        let versions = sqlx::query_as::<_, (Uuid, Uuid, String)>(&format!(
            r"
            SELECT v.claim_id, v.id, v.content
              FROM public.claim_versions v
             WHERE v.claim_id = ANY($1)
             ORDER BY v.claim_id, v.id
             {lock_versions}
            "
        ))
        .bind(&claim_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        let evidence = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Option<String>,
                serde_json::Value,
                Option<String>,
                Vec<u8>,
            ),
        >(&format!(
            r"
                SELECT e.claim_id, e.id, e.raw_content, e.properties, e.source_url,
                       e.content_hash
                  FROM public.evidence e
                  JOIN public.claims c ON c.id = e.claim_id
                 WHERE e.claim_id = ANY($1)
                   AND {SEAL_EVIDENCE_OWNER_PREDICATE}
                 ORDER BY e.claim_id, e.id
                 {lock_evidence}
                "
        ))
        .bind(&claim_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        // After the evidence rows are locked (at the commit), so no ledger row
        // about them, or about the claims, can be added from here on.
        let mut ledger: std::collections::HashMap<Uuid, Vec<seal_ledger::LedgerRow>> =
            std::collections::HashMap::new();
        for (claim_id, row) in seal_ledger::ledger_rows_conn(conn, &claim_ids).await? {
            ledger.entry(claim_id).or_default().push(row);
        }
        if !ledger.is_empty() {
            Self::require_ledger_proof_conn(conn, &claim_ids, signer).await?;
        }

        Ok(heads
            .into_iter()
            .map(|(claim_id, content, labels, properties)| SealManifestItem {
                claim_id,
                content,
                labels,
                properties: seal_ledger::fold_ledger_rows(
                    &properties,
                    &seal_ledger::prove_ledger_rows(
                        claim_id,
                        ledger.remove(&claim_id).unwrap_or_default(),
                        signer,
                    ),
                ),
                versions: versions
                    .iter()
                    .filter(|(cid, ..)| *cid == claim_id)
                    .map(|(_, id, content)| SealManifestVersion {
                        id: *id,
                        content: content.clone(),
                    })
                    .collect(),
                evidence: evidence
                    .iter()
                    .filter(|(cid, ..)| *cid == claim_id)
                    .map(
                        |(_, id, raw_content, properties, source_url, content_hash)| {
                            SealManifestEvidence {
                                id: *id,
                                raw_content: raw_content.clone(),
                                // The URL is plaintext the seal NULLs and the
                                // digest one it replaces, so both travel inside
                                // the encrypted properties.
                                properties: seal_manifest_evidence_properties(
                                    properties,
                                    source_url.as_deref(),
                                    content_hash,
                                ),
                            }
                        },
                    )
                    .collect(),
            })
            .collect())
    }

    /// The k-means clusters with a sealed member (backlog 06cdffaa), ordered,
    /// with the number of rows stored of each. Reads only.
    ///
    /// ONE sealed member is enough (one with a `claim_encryption` row), however
    /// many members are not sealed. `claims` narrows the sealed members looked
    /// at to those ids; `None` looks at every sealed claim, which is the
    /// one-off pass for claims sealed before (the operator runs it as
    /// `epigraph-operator privatization purge-sealed-centroids`).
    ///
    /// # Why the whole cluster goes
    ///
    /// `cluster_centroids` (migrations 001, 027, 222) holds a k-means centroid
    /// per cluster of a clustering run: `umap_centroid`, a mean of member
    /// points in `scripts/cluster_claims.py`'s 32-d UMAP space, plus the
    /// legacy padded `centroid` and `centroid_3072`. It carries no tenancy
    /// column and no policy, and the sealed member's point is part of the
    /// mean. It cannot be recomputed without the sealed members as the theme
    /// centroids are (step 2b): the members' UMAP coordinates are not stored,
    /// and the fit was over a sample nothing records. Nor can it be nulled:
    /// 222's CHECK `cluster_centroids_has_a_centroid` requires one centroid
    /// column. So the row is deleted.
    ///
    /// The cluster's `claim_clusters` rows go with it, those of its unsealed
    /// members too: each states a distance to the deleted centroid and names a
    /// cluster that is no longer one. `cluster_claims.py --assign-only --resume
    /// --run-id <run>` gives the unsealed members the nearest cluster the run
    /// has left (it maps a run with a deleted cluster by its stored ids); a
    /// sealed claim has no embedding and gets none. Run it before
    /// `project_to_themes.py`, which reads the memberships.
    ///
    /// This finds a cluster through its members as they are now. A centroid whose
    /// members moved on is [`Self::centroids_above_their_members_conn`]'s.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn clusters_with_sealed_members_conn(
        conn: &mut PgConnection,
        claims: Option<&[Uuid]>,
    ) -> Result<Vec<SealedMemberCluster>, DbError> {
        sqlx::query_as(&format!(
            "{CLUSTERS_WITH_SEALED_MEMBERS} \
             SELECT t.cluster_run_id, t.cluster_id, \
                    (SELECT count(*) FROM public.cluster_centroids cc \
                      WHERE cc.cluster_run_id = t.cluster_run_id \
                        AND cc.cluster_id = t.cluster_id) AS centroids, \
                    (SELECT count(*) FROM public.claim_clusters m \
                      WHERE m.cluster_run_id = t.cluster_run_id \
                        AND m.cluster_id = t.cluster_id) AS memberships \
               FROM touched t ORDER BY t.cluster_run_id, t.cluster_id"
        ))
        .bind(claims)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// DELETE the `cluster_centroids` and `claim_clusters` rows of the clusters
    /// [`Self::clusters_with_sealed_members_conn`] reports, in the caller's
    /// transaction, and return the clusters with the rows deleted, ordered.
    /// Step 2c of [`Self::seal_claims_conn`] calls it with the claims it sealed.
    ///
    /// The memberships are how the stored labels of these clusters, and of
    /// their runs, are found ([`crate::repos::seal_map_rows`]): clear the labels
    /// first.
    ///
    /// Needs DELETE on both tables, which 070 does not grant
    /// `epigraph_maintenance` (like DELETE on the tables step 7 empties): the
    /// seal, and this pass under `--apply`, run as the table owner.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault (`42501` without the DELETE grant).
    pub async fn delete_clusters_with_sealed_members_conn(
        conn: &mut PgConnection,
        claims: Option<&[Uuid]>,
    ) -> Result<Vec<SealedMemberCluster>, DbError> {
        // One statement, so both DELETEs and `touched` read one snapshot: the
        // memberships are what `touched` is computed from.
        sqlx::query_as(&format!(
            "{CLUSTERS_WITH_SEALED_MEMBERS}, \
             gone_centroids AS ( \
                 DELETE FROM public.cluster_centroids cc USING touched t \
                  WHERE cc.cluster_run_id = t.cluster_run_id AND cc.cluster_id = t.cluster_id \
                 RETURNING cc.cluster_run_id, cc.cluster_id \
             ), \
             gone_members AS ( \
                 DELETE FROM public.claim_clusters m USING touched t \
                  WHERE m.cluster_run_id = t.cluster_run_id AND m.cluster_id = t.cluster_id \
                 RETURNING m.cluster_run_id, m.cluster_id \
             ) \
             SELECT t.cluster_run_id, t.cluster_id, \
                    (SELECT count(*) FROM gone_centroids g \
                      WHERE g.cluster_run_id = t.cluster_run_id \
                        AND g.cluster_id = t.cluster_id) AS centroids, \
                    (SELECT count(*) FROM gone_members g \
                      WHERE g.cluster_run_id = t.cluster_run_id \
                        AND g.cluster_id = t.cluster_id) AS memberships \
               FROM touched t ORDER BY t.cluster_run_id, t.cluster_id"
        ))
        .bind(claims)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// The `cluster_centroids` rows whose cluster has fewer `claim_clusters` rows
    /// than `claim_count` says, or none, ordered. Reads only.
    ///
    /// An assignment sets `claim_count` to the memberships it wrote, and a claim
    /// has one membership over all runs, so a lower count means that members
    /// were moved to another cluster or run, or are gone, and the centroid is no
    /// longer the mean of its members.
    ///
    /// Assigning the run again sets `claim_count` anew: look before that, not
    /// after.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn centroids_above_their_members_conn(
        conn: &mut PgConnection,
    ) -> Result<Vec<CentroidAboveItsMembers>, DbError> {
        sqlx::query_as(&format!(
            "SELECT cc.cluster_run_id, cc.cluster_id, cc.claim_count \
               FROM public.cluster_centroids cc WHERE {CENTROID_ABOVE_ITS_MEMBERS} \
              ORDER BY cc.cluster_run_id, cc.cluster_id"
        ))
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// DELETE the rows [`Self::centroids_above_their_members_conn`] reports, in
    /// the caller's transaction, and return them, ordered. The memberships that
    /// are left stay. Needs DELETE on `cluster_centroids`, as
    /// [`Self::delete_clusters_with_sealed_members_conn`] does.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault (`42501` without the DELETE grant).
    pub async fn delete_centroids_above_their_members_conn(
        conn: &mut PgConnection,
    ) -> Result<Vec<CentroidAboveItsMembers>, DbError> {
        sqlx::query_as(&format!(
            "WITH gone AS ( \
                 DELETE FROM public.cluster_centroids cc WHERE {CENTROID_ABOVE_ITS_MEMBERS} \
                 RETURNING cc.cluster_run_id, cc.cluster_id, cc.claim_count \
             ) SELECT * FROM gone ORDER BY cluster_run_id, cluster_id"
        ))
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// THE SEAL MUTATION. The whole §6.5.4 TCB, in the caller's transaction.
    ///
    /// Returns the ids it actually sealed. A claim that already carries a
    /// `claim_encryption` row is skipped whole — it is not re-sentinelled and
    /// its derived rows are not re-deleted — so a re-delivered commit is a
    /// no-op rather than a second, differently-keyed seal over a row whose
    /// plaintext is already gone.
    ///
    /// # Every statement in one transaction, no partial seal
    ///
    /// The caller opens the transaction and the caller commits it. Every
    /// statement below is bounded to the ids the first one actually inserted,
    /// so the set that gets a ciphertext row and the set that loses its
    /// plaintext are the same set by construction rather than by care.
    ///
    /// What each statement is for:
    ///
    /// 1. `claim_encryption` — the ciphertext for `content`, `labels` and
    ///    `properties`. `encrypted_properties` is written here; the
    ///    `ClaimEncryptionRepository` shipped by an earlier slice cannot write
    ///    that column at all, which is why this INSERT is inline rather than a
    ///    call into it. Writing it here also keeps the whole ceremony on ONE
    ///    explicitly-acquired maintenance connection — the caller's — which is
    ///    the property the rest of this module holds and is worth more than the
    ///    two lines the reuse would have saved.
    /// 2. `claims` — the sentinel, the ciphertext hash, and the emptying of
    ///    every plaintext-derived column. **`embedding_3072` is nulled here and
    ///    is absent from §6.5.4's table.** It is a second, live
    ///    `vector(3072)` ANN column on the same row, written by the re-embed
    ///    path and read offline (recall and search stopped serving it,
    ///    backlog c54590e7); leaving it would keep
    ///    a plaintext-derived vector on a sealed claim, which is the exact
    ///    defect the plan's own audit clause was written to catch one column
    ///    over. `content_tsv` needs no statement — it is `GENERATED ALWAYS` and
    ///    follows `content`. Step 2b then takes the claim out of its theme
    ///    (`claims.theme_id`) and recomputes each theme it left
    ///    (`claim_themes.centroid`, `claim_count`, and a set `centroid_3072`)
    ///    from the remaining embedded members (backlogs f43ef0a6, 288801f8): a
    ///    centroid is an aggregate of member vectors, so nulling the claim's
    ///    vector without recomputing it leaves the sealed vector folded into
    ///    the theme. The theme's label is left as it is, and the ids of the
    ///    themes the seal touched are recorded for a maintenance relabel
    ///    ([`SEAL_THEMES_TOUCHED_EVENT`], backlog ab53f23d).
    ///    Step 2c deletes the centroid and the memberships of every clustering
    ///    run's cluster that has one of these claims as a member (backlog
    ///    06cdffaa, [`Self::delete_clusters_with_sealed_members_conn`]).
    /// 3. `claim_version_encryption` + 4. `claim_versions` — the complete
    ///    plaintext version history, which is the survivor §6.5.4 names first.
    /// 5. `evidence_encryption` + 6. `evidence` — including
    ///    `embedding_3072` again, and `privacy_tier`, which the plan's DDL for
    ///    this table omits and the applied schema requires. Only the rows the
    ///    claim's owner holds ([`SEAL_EVIDENCE_OWNER_PREDICATE`], ruling R-78),
    ///    selected by one read first, whatever evidence the commit names.
    ///    Then the rows of [`SEAL_DELETE_EVIDENCE_TABLES`] for the same
    ///    evidence, which the blanking UPDATE does not reach.
    ///    Statement 6b then puts the provenance ledger's rows about the claim
    ///    and that evidence in their sealed form
    ///    ([`crate::repos::seal_ledger`], migration 519).
    /// 7. The derived-extraction DELETEs, over
    ///    [`SEAL_DELETE_TABLES`], keeping the writer-owned rows of
    ///    [`SEAL_KEEPS_WRITER_OWNED`] (an outsider's challenge, ruling R-5).
    ///
    /// Statement 1b clears the claim's stored cluster labels, 7a the matcher's
    /// words about it
    /// ([`crate::repos::match_candidate::MatchCandidateRepo::clear_words_of_sealed_conn`]),
    /// 7b its graph
    /// neighbourhoods' labels and its graph-map membership rows, 7c its text
    /// and the names in the stored Atlas maps that drew it
    /// ([`crate::repos::seal_map_rows`]).
    ///
    /// # Signatures: stashed, then re-signed (backlog aa366aa6)
    ///
    /// A claim's and an evidence row's `signature` is over the PLAINTEXT
    /// digest. Statements 1 and 5 copy each row's `signature` / `signer_id`
    /// into its ciphertext row (`pre_seal_signature`, `pre_seal_signer_id`,
    /// `pre_seal_stashed`; migration 357), where 077's group-scoped policy
    /// keeps it. Statement 2 then gives the claim `attest`'s v1 signature over
    /// the new `content_hash` (BLAKE3 of the ciphertext) with `attest`'s
    /// signer agent as `signer_id`, so the sealed row verifies as the server's
    /// record of the sealed form; with no key (`None`) the claim is left
    /// unsigned. Statement 6 leaves the stashed evidence rows unsigned: their
    /// digest becomes an id-derived sentinel, which a signature would not
    /// describe. [`Self::unseal_claims_conn`] restores the originals.
    ///
    /// # Owner: only the sealing group's own claims (backlog e06b0444)
    ///
    /// Every claim of `items` must be owned by `group_id`, checked after the
    /// row locks below, or the whole call is refused (`DbError::Conflict`) and
    /// nothing is written. This connection passes row security, so migration
    /// 232's binding of a `claim_encryption` row to its claim's owner admits
    /// anything here; without the check a claim another group came to own
    /// after the plan was applied would be sealed under the plan's group key
    /// (one the owner's members hold no share of), its plaintext served to the
    /// plan group's admins first by the manifest
    /// ([`Self::seal_manifest_page_conn`], which leaves such a claim out).
    ///
    /// # Ordering: restrict first, then seal
    ///
    /// Statement 1 fires `claim_encryption_no_public_sealed` (migration 081,
    /// coded PRV01 by 176, body last re-stated by 227), which raises `42501`
    /// on sealing a claim that is still `visibility='public'`. That is the
    /// backstop, not the control: the route refuses a plan that has not been
    /// applied. It is load-bearing anyway, because it is what makes the
    /// ordering an invariant of the database rather than of this function.
    ///
    /// # Row locks (migration 227) and their order (backlog d1818fd0)
    ///
    /// Before statement 1 this function locks every claim row of `items`
    /// `FOR UPDATE` in ascending id order ([`Self::lock_claims_in_id_order_conn`]),
    /// through migration 545's lock function: as `epigraph_publicize_claims`
    /// and `epigraph_share_claims_with_team` take them. So the seal waits on a
    /// concurrent publicize there, before it writes anything, and the publicize
    /// then either commits first (and 227's trigger, which reads each claim's
    /// visibility `FOR NO KEY UPDATE` on the lock the seal now holds, refuses
    /// the seal) or waits for the seal (and is refused by 074). A claim still
    /// contended after the session's `lock_timeout`, or 5 s when that is longer
    /// or unset, surfaces as `VIS04` (`40001`) from that first lock, which
    /// aborts the transaction with nothing written. Before this the rows were
    /// locked in the caller's order, by 227's trigger as statement 1 inserted
    /// each row, and a seal sent `[b, a]` beside a publicize of `[a, b]`
    /// aborted one of them with `40P01`. `items` is also sorted by `claim_id`
    /// and statement 1 inserts `ORDER BY claim_id`, so the trigger's own locks
    /// follow the same order even where its locking read finds no row to lock.
    ///
    /// A re-delivered commit running beside the first waits at that lock,
    /// then finds the ciphertext rows (`ON CONFLICT DO NOTHING`) and returns
    /// nothing.
    ///
    /// A duplicate `claim_id` keeps its FIRST occurrence, which is the one
    /// statement 1's `ON CONFLICT DO NOTHING` kept before; statement 2 used to
    /// take its hash from either copy, so a duplicate with different bytes
    /// could pair one copy's ciphertext with the other's hash.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault. A `42501` from statement 1 is the PRV01
    /// guard refusing an unrestricted claim; a `40001` (`VIS04`) from the first
    /// lock is a lock wait that timed out (above); the commit route has locked
    /// the same rows before, with [`Self::lock_claims_for_seal_conn`], where
    /// that is a `55P03`. A `40P01` is still possible against a writer that
    /// does not take claim rows in id order, or that locks other rows first.
    /// The seal locks the matcher's links in id order, after the claims and
    /// their candidates. A supersession, a merge and a consolidation keep to
    /// the same order: the claims by id, then the links between claims that
    /// they move, by id. The refused seal has written nothing, and the commit
    /// may be retried.
    pub async fn seal_claims_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        epoch: i32,
        items: &[SealCommitItem],
        attest: Option<crate::repos::EdgeSigningKey<'_>>,
    ) -> Result<Vec<Uuid>, DbError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        // Ascending claim id, first occurrence kept: the lock order a
        // publicize uses (see "Row locks" above). A stable sort, so
        // `dedup_by_key` keeps the caller's first copy of a duplicate.
        let mut ordered: Vec<&SealCommitItem> = items.iter().collect();
        ordered.sort_by_key(|i| i.claim_id);
        ordered.dedup_by_key(|i| i.claim_id);
        let items = ordered;
        let claim_ids: Vec<Uuid> = items.iter().map(|i| i.claim_id).collect();
        Self::lock_claims_in_id_order_conn(conn, &claim_ids).await?;
        // Every claim is `group_id`'s, read under the lock just taken, so no
        // re-own can land between this check and the writes (see "Owner"
        // above). An id with no row is left to the foreign key, as before.
        let foreign: Vec<Uuid> = sqlx::query_scalar::<_, Uuid>(
            r"
            SELECT c.id FROM public.claims c
             WHERE c.id = ANY($1) AND c.owner_group_id IS DISTINCT FROM $2
             ORDER BY c.id
            ",
        )
        .bind(&claim_ids)
        .bind(group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        if !foreign.is_empty() {
            return Err(DbError::Conflict {
                reason: format!(
                    "{} of the claims in this seal are not owned by the sealing group (first: \
                     {}); a claim is sealed only under its owner group's key, so nothing was \
                     sealed",
                    foreign.len(),
                    foreign[0]
                ),
            });
        }
        let content_cts: Vec<Vec<u8>> = items.iter().map(|i| i.content_ct.clone()).collect();
        let labels_cts: Vec<Vec<u8>> = items.iter().map(|i| i.labels_ct.clone()).collect();
        let props_cts: Vec<Vec<u8>> = items.iter().map(|i| i.properties_ct.clone()).collect();
        let hashes: Vec<Vec<u8>> = items.iter().map(|i| i.content_hash.clone()).collect();
        // The server's re-signature of each sealed form (backlog aa366aa6):
        // a v1 claim signature over the NEW `content_hash` (BLAKE3 of the
        // ciphertext), the same scheme `POST /api/v1/claims` attests a row
        // with. `None` throughout when no key is configured: the sealed row
        // is then left unsigned rather than keeping a signature over the
        // plaintext digest (see statement 2).
        let resigned: Vec<Option<Vec<u8>>> = match attest {
            None => vec![None; items.len()],
            Some(k) => items
                .iter()
                .map(|i| {
                    let digest: [u8; 32] =
                        i.content_hash
                            .as_slice()
                            .try_into()
                            .map_err(|_| DbError::InvalidData {
                                reason: format!(
                                    "content_hash for claim {} is {} bytes; a BLAKE3 digest is 32",
                                    i.claim_id,
                                    i.content_hash.len()
                                ),
                            })?;
                    Ok(Some(
                        k.signer
                            .sign_entity(epigraph_crypto::SignedEntity::Claim, &digest)
                            .to_vec(),
                    ))
                })
                .collect::<Result<_, DbError>>()?,
        };
        let resigner: Option<Uuid> = attest.map(|k| k.signer_id);

        // 1. The ciphertext row. ON CONFLICT DO NOTHING is what makes a
        //    re-delivered commit a no-op; the RETURNING set is what bounds
        //    every statement after it. `ORDER BY t.claim_id` is the lock
        //    order: 227's trigger locks each claim row as its row is inserted.
        //    It also takes the PRE-SEAL STASH (migration 357): the claim's
        //    `signature` / `signer_id` as they are now, before statement 2
        //    replaces them, with `pre_seal_stashed` saying the stash was
        //    taken. A LEFT JOIN, so a claim id with no row still fails on
        //    the foreign key rather than being skipped.
        let sealed: Vec<Uuid> = sqlx::query_scalar::<_, Uuid>(
            r"
            INSERT INTO public.claim_encryption
                   (claim_id, group_id, epoch, privacy_tier,
                    encrypted_content, encrypted_labels, encrypted_properties,
                    pre_seal_signature, pre_seal_signer_id, pre_seal_stashed)
            SELECT t.claim_id, $5, $6, $7, t.content_ct, t.labels_ct, t.props_ct,
                   c.signature, c.signer_id, true
              FROM unnest($1::uuid[], $2::bytea[], $3::bytea[], $4::bytea[])
                AS t(claim_id, content_ct, labels_ct, props_ct)
              LEFT JOIN public.claims c ON c.id = t.claim_id
             ORDER BY t.claim_id
            ON CONFLICT (claim_id) DO NOTHING
            RETURNING claim_id
            ",
        )
        .bind(&claim_ids)
        .bind(&content_cts)
        .bind(&labels_cts)
        .bind(&props_cts)
        .bind(group_id)
        .bind(epoch)
        .bind(SEALED_PRIVACY_TIER)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        if sealed.is_empty() {
            return Ok(Vec::new());
        }

        // 1b. The stored cluster labels (backlog 06cdffaa), while the claims'
        //     content is still there to be matched against them.
        crate::repos::seal_map_rows::SealMapRowsRepository::clear_labels_at_seal_conn(
            conn, &sealed,
        )
        .await?;

        // 2. The claim itself. Its signature is REPLACED (backlog aa366aa6):
        //    the original is a signature over BLAKE3 of the plaintext, so
        //    left here it would no longer verify over the row's digest, and
        //    it would let anyone who reads the row confirm a guessed
        //    plaintext against the signer's public key. Statement 1 stashed
        //    it; the row now carries the server's signature over the
        //    ciphertext digest, signed as `resigner`, or no signature at all
        //    when no key is configured.
        sqlx::query(&format!(
            r"
            UPDATE public.claims c
               SET content = {SEAL_CONTENT_SENTINEL},
                   content_hash = t.content_hash,
                   signature = t.signature,
                   signer_id = CASE WHEN t.signature IS NULL THEN NULL ELSE $4::uuid END,
                   embedding = NULL,
                   embedding_3072 = NULL,
                   labels = ARRAY[]::text[],
                   properties = '{{}}'::jsonb,
                   updated_at = now()
              FROM unnest($1::uuid[], $2::bytea[], $5::bytea[])
                AS t(claim_id, content_hash, signature)
             WHERE c.id = t.claim_id AND c.id = ANY($3)
            "
        ))
        .bind(&claim_ids)
        .bind(&hashes)
        .bind(&sealed)
        .bind(resigner)
        .bind(&resigned)
        .execute(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        // 2b. The theme channel (backlog f43ef0a6). `claim_themes.centroid` is
        //     an average OVER MEMBER EMBEDDINGS and `claim_count` a count of
        //     embedded members, both denormalised and recomputed only by an
        //     explicit maintenance call; a theme's label is itself a summary
        //     of what its members say. Statement 2 removes the sealed vector
        //     from the row but not from the aggregate it was folded into, so
        //     without this a theme the sealed claim belonged to kept a
        //     centroid that still averaged that vector, and a ONE-member
        //     theme's centroid WAS that vector. The membership is dropped and
        //     each affected theme recomputed here, in the seal's transaction,
        //     with `ClaimThemeRepository::recompute_centroids`' definitions. Written
        //     unconditionally, so a theme left with no embedded member gets a
        //     NULL centroid and a zero count rather than keeping the sealed
        //     vector (it is unassignable until it is settled, below, which
        //     the alternative would not be, and the alternative is the leak).
        //     `centroid_3072` is the same channel one column over (backlog
        //     288801f8): `scripts/seed_themes_from_textbooks.py` seeds it as
        //     the mean of the L1 claim's and its `decomposes_to` descendants'
        //     `embedding_3072` and then sets those claims' `theme_id` to the
        //     theme, and `scripts/theme_cap_split.py` re-averages members into
        //     it, so a one-member theme's `centroid_3072` IS the member's
        //     vector, readable offline. It is recomputed here from the
        //     remaining members' `embedding_3072` (NULL when none remain), and
        //     only where it was set: a NULL one stays NULL. (The search route
        //     once picked the 3072 index by how many themes had one; since
        //     backlog c54590e7 it reads only the 1536-d centroid.)
        //     Residual, not closed here: only the sealed claims' CURRENT
        //     themes are recomputed. The seed script's later `theme_id`
        //     assignment overwrites an earlier one, and atoms converge across
        //     documents, so an atom under several seeded sections stays folded
        //     into an earlier theme's seeded `centroid` / `centroid_3072`
        //     without being its member; the seal cannot find that theme (no
        //     record says which vectors a seeded centroid averaged). The
        //     vector is diluted by the other members there, but it is the same
        //     class of leak and needs a one-off recompute of seeded centroids
        //     from their current members.
        //     A theme this leaves with no embedded member is re-seeded or
        //     retired by maintenance, not here (deleting a theme takes the
        //     maintenance role): the Atlas nightly runs
        //     `ClaimThemeRepository::settle_seal_emptied_themes`, which finds
        //     it through the record written below.
        //     An unseal does not restore `theme_id`; the unthemed-assignment
        //     sweep re-themes the claim once it is re-embedded.
        let themes: Vec<Uuid> = sqlx::query_scalar::<_, Uuid>(
            r"
            WITH prior AS (
                SELECT c.id, c.theme_id
                  FROM public.claims c
                 WHERE c.id = ANY($1) AND c.theme_id IS NOT NULL
            ),
            cleared AS (
                UPDATE public.claims c
                   SET theme_id = NULL
                  FROM prior
                 WHERE c.id = prior.id
                RETURNING prior.theme_id
            )
            SELECT DISTINCT theme_id FROM cleared
            ",
        )
        .bind(&sealed)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        if !themes.is_empty() {
            let recomputed: Vec<(Uuid, bool, bool)> = sqlx::query_as(
                r"
                UPDATE public.claim_themes t
                   SET centroid = (SELECT avg(c.embedding)::vector(1536)
                                     FROM public.claims c
                                    WHERE c.theme_id = t.id AND c.embedding IS NOT NULL),
                       centroid_3072 = CASE
                           WHEN t.centroid_3072 IS NULL THEN NULL
                           ELSE (SELECT avg(c.embedding_3072)::vector(3072)
                                   FROM public.claims c
                                  WHERE c.theme_id = t.id AND c.embedding_3072 IS NOT NULL)
                       END,
                       claim_count = (SELECT count(*)::int4
                                        FROM public.claims c
                                       WHERE c.theme_id = t.id AND c.embedding IS NOT NULL),
                       updated_at = now()
                  FROM (SELECT p.id, p.centroid_3072 IS NOT NULL AS had_3072
                          FROM public.claim_themes p
                         WHERE p.id = ANY($1)) prior
                 WHERE t.id = prior.id
                RETURNING t.id, t.centroid IS NULL, prior.had_3072 AND t.centroid_3072 IS NULL
                ",
            )
            .bind(&themes)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
            // Reported, not retired: a theme left with no embedded member is
            // unassignable until the nightly's
            // `ClaimThemeRepository::settle_seal_emptied_themes` re-seeds or
            // retires it (backlog 288801f8). A theme that
            // keeps a 1536-d centroid but loses its 3072-d one is reported
            // too: it drops out of the count the search route uses to pick
            // the 3072 index.
            let emptied: Vec<Uuid> = recomputed
                .iter()
                .filter_map(|&(id, null, _)| null.then_some(id))
                .collect();
            let lost_3072: Vec<Uuid> = recomputed
                .iter()
                .filter_map(|&(id, null, lost)| (lost && !null).then_some(id))
                .collect();
            if !emptied.is_empty() {
                tracing::warn!(
                    themes = ?emptied,
                    "this seal's transaction leaves these themes with no embedded member \
                     (if it commits): no centroid, so unassignable until the Atlas nightly re-seeds or \
                     retires them"
                );
            }
            if !lost_3072.is_empty() {
                tracing::warn!(
                    themes = ?lost_3072,
                    "this seal's transaction leaves these themes with no member holding a \
                     3072-d embedding (if it commits): their centroid_3072 is now NULL"
                );
            }
            // The theme LABEL channel (backlog ab53f23d). See
            // [`SEAL_THEMES_TOUCHED_EVENT`]: the ids are recorded for the
            // maintenance relabel, and `claim_themes` is not written.
            // Stamped with the time of the INSERT, under the caller's
            // privatization lock, so a relabel run can chain cutoffs; never
            // earlier than the transaction's start, whatever the clock does.
            sqlx::query(
                "INSERT INTO public.security_events \
                        (event_type, agent_id, success, details, created_at) \
                 VALUES ($1, NULL, true, jsonb_build_object($2::text, to_jsonb($3::uuid[])), \
                         GREATEST(now(), clock_timestamp()))",
            )
            .bind(SEAL_THEMES_TOUCHED_EVENT)
            .bind(SEAL_TOUCHED_THEME_IDS_KEY)
            .bind(&themes)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        }

        // 2c. The k-means cluster channel (backlog 06cdffaa). See
        //     [`Self::clusters_with_sealed_members_conn`]: the centroid of every
        //     cluster one of these claims is a member of averages its vector,
        //     so the centroid goes, with every `claim_clusters` row of the
        //     cluster. After 1b, which finds the labels through those rows.
        let cleared = Self::delete_clusters_with_sealed_members_conn(conn, Some(&sealed)).await?;
        if !cleared.is_empty() {
            tracing::info!(
                clusters = ?cleared,
                "this seal's transaction deletes the centroids and memberships of these clusters, \
                 which have a sealed member (if it commits)"
            );
        }

        // 3/4. Version history.
        let (version_ids, version_cts): (Vec<Uuid>, Vec<Vec<u8>>) = items
            .iter()
            .filter(|i| sealed.contains(&i.claim_id))
            .flat_map(|i| i.versions.iter().map(|v| (v.id, v.content_ct.clone())))
            .unzip();
        if !version_ids.is_empty() {
            sqlx::query(
                r"
                INSERT INTO public.claim_version_encryption
                       (claim_version_id, claim_id, group_id, epoch, encrypted_content)
                SELECT t.version_id, v.claim_id, $3, $4, t.content_ct
                  FROM unnest($1::uuid[], $2::bytea[]) AS t(version_id, content_ct)
                  JOIN public.claim_versions v ON v.id = t.version_id
                ON CONFLICT (claim_version_id) DO NOTHING
                ",
            )
            .bind(&version_ids)
            .bind(&version_cts)
            .bind(group_id)
            .bind(epoch)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;

            sqlx::query(&format!(
                r"
                UPDATE public.claim_versions v
                   SET content = {SEAL_VERSION_SENTINEL}
                 WHERE v.id = ANY($1)
                "
            ))
            .bind(&version_ids)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        }

        // 5/6. Evidence: only the rows the claim's owner holds (ruling R-78,
        //      [`SEAL_EVIDENCE_OWNER_PREDICATE`]), whatever the commit names.
        //      Read once, so the ciphertext INSERT and the blanking UPDATE
        //      cover the same set.
        let named: Vec<Uuid> = items
            .iter()
            .filter(|i| sealed.contains(&i.claim_id))
            .flat_map(|i| i.evidence.iter().map(|e| e.id))
            .collect();
        let owners: HashSet<Uuid> = if named.is_empty() {
            HashSet::new()
        } else {
            sqlx::query_scalar::<_, Uuid>(&format!(
                r"
                SELECT e.id
                  FROM public.evidence e
                  JOIN public.claims c ON c.id = e.claim_id
                 WHERE e.id = ANY($1)
                   AND e.claim_id = ANY($2)
                   AND {SEAL_EVIDENCE_OWNER_PREDICATE}
                "
            ))
            .bind(&named)
            .bind(&sealed)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?
            .into_iter()
            .collect()
        };
        let mut evidence_ids: Vec<Uuid> = Vec::new();
        let mut evidence_cts: Vec<Vec<u8>> = Vec::new();
        let mut evidence_prop_cts: Vec<Vec<u8>> = Vec::new();
        for item in items.iter().filter(|i| sealed.contains(&i.claim_id)) {
            for e in item.evidence.iter().filter(|e| owners.contains(&e.id)) {
                evidence_ids.push(e.id);
                evidence_cts.push(e.content_ct.clone());
                evidence_prop_cts.push(e.properties_ct.clone());
            }
        }
        if !evidence_ids.is_empty() {
            // The pre-seal stash again (migration 357): the row's signature
            // is over its plaintext digest, the oracle backlog 12b68201
            // removed from `content_hash`. RETURNING names the rows whose
            // stash this statement took; only those lose their signature
            // below, so a row whose ciphertext row already existed keeps
            // the signature nothing stashed.
            let stashed: Vec<Uuid> = sqlx::query_scalar::<_, Uuid>(
                r"
                INSERT INTO public.evidence_encryption
                       (evidence_id, group_id, epoch, privacy_tier,
                        encrypted_content, encrypted_properties,
                        pre_seal_signature, pre_seal_signer_id, pre_seal_stashed)
                SELECT t.evidence_id, $4, $5, $6, t.content_ct, t.props_ct,
                       e.signature, e.signer_id, true
                  FROM unnest($1::uuid[], $2::bytea[], $3::bytea[])
                    AS t(evidence_id, content_ct, props_ct)
                  LEFT JOIN public.evidence e ON e.id = t.evidence_id
                ON CONFLICT (evidence_id) DO NOTHING
                RETURNING evidence_id
                ",
            )
            .bind(&evidence_ids)
            .bind(&evidence_cts)
            .bind(&evidence_prop_cts)
            .bind(group_id)
            .bind(epoch)
            .bind(SEALED_PRIVACY_TIER)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;

            // The evidence row is NOT re-signed: its digest becomes the
            // id-derived [`SEAL_EVIDENCE_DIGEST_SENTINEL`], so a server
            // signature over it would attest nothing about the row.
            sqlx::query(&format!(
                r"
                UPDATE public.evidence e
                   SET raw_content = $2,
                       content_hash = {SEAL_EVIDENCE_DIGEST_SENTINEL},
                       embedding = NULL,
                       embedding_3072 = NULL,
                       properties = '{{}}'::jsonb,
                       source_url = NULL,
                       signature = CASE WHEN e.id = ANY($3) THEN NULL ELSE e.signature END,
                       signer_id = CASE WHEN e.id = ANY($3) THEN NULL ELSE e.signer_id END
                 WHERE e.id = ANY($1)
                "
            ))
            .bind(&evidence_ids)
            .bind(SEAL_EVIDENCE_SENTINEL)
            .bind(&stashed)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;

            // The per-space vectors of the same rows (migration 449), which
            // the blanking above does not reach. AFTER it, on purpose: a
            // vector writer holds the evidence row's lock until it commits,
            // so the UPDATE waits for it and this statement's snapshot then
            // sees its row. The other way round the row would be missed and
            // 449's commit-time check would abort the seal.
            for table in SEAL_DELETE_EVIDENCE_TABLES {
                sqlx::query(&format!(
                    "DELETE FROM public.{table} WHERE evidence_id = ANY($1)"
                ))
                .bind(&evidence_ids)
                .execute(&mut *conn)
                .await
                .map_err(|source| DbError::QueryFailed { source })?;
            }
        }

        // 6b. The provenance ledger's rows about these claims and this evidence,
        //     whose values are in the ciphertext of statement 1.
        Self::require_ledger_proof_conn(conn, &sealed, attest).await?;
        seal_ledger::seal_ledger_rows_conn(conn, &sealed).await?;

        // 7. The derived extractions. Deleted, not encrypted. EXCEPT an
        //    outsider's challenge (ruling R-5): see [`SEAL_KEEPS_WRITER_OWNED`].
        for table in SEAL_DELETE_TABLES {
            let keep = if SEAL_KEEPS_WRITER_OWNED.contains(table) {
                " AND NOT writer_owned"
            } else {
                ""
            };
            sqlx::query(&format!(
                "DELETE FROM public.{table} WHERE claim_id = ANY($1){keep}"
            ))
            .bind(&sealed)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        }

        // 7a. The matcher's words about the claims.
        crate::repos::match_candidate::MatchCandidateRepo::clear_words_of_sealed_conn(
            conn, &sealed,
        )
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        // 7b. The claims' places on the graph map (backlog 06cdffaa).
        crate::repos::seal_map_rows::SealMapRowsRepository::clear_graph_rows_conn(
            conn,
            Some(&sealed),
        )
        .await?;

        // 7c. Their text, their evidence's and the names in the stored Atlas
        //     maps that drew them (after statement 5, which says which evidence
        //     is sealed). Last: it takes the maps' publish locks.
        crate::repos::seal_map_rows::SealMapRowsRepository::clear_atlas_text_conn(
            conn,
            Some((&sealed, group_id)),
        )
        .await?;

        Ok(sealed)
    }

    /// One page of a plan's UNSEAL MANIFEST: ciphertext only.
    ///
    /// No `Viewer` and no marker, and — unlike the seal manifest — nothing here
    /// is a disclosure: every byte it returns is already ciphertext bound to a
    /// key the server does not hold. The authority is still §6.6's, checked in
    /// the route, because knowing WHICH claims are sealed is itself
    /// information; but there is no plaintext predicate to spend a viewer on.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn unseal_manifest_page_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<UnsealManifestItem>, DbError> {
        let heads = sqlx::query_as::<_, UnsealManifestHead>(
            r"
            SELECT ce.claim_id, ce.epoch, ce.encrypted_content,
                   ce.encrypted_labels, ce.encrypted_properties
              FROM public.claim_encryption ce
              JOIN public.privatization_plan_items i
                ON i.entity_id = ce.claim_id AND i.kind = 'claim'
             WHERE i.plan_id = $1
               AND ($2::uuid IS NULL OR ce.claim_id > $2)
             ORDER BY ce.claim_id
             LIMIT $3
            ",
        )
        .bind(plan_id)
        .bind(after)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Self::unseal_manifest_items_conn(conn, heads).await
    }

    /// The ciphertext of those of `claim_ids` that are sealed for `group_id`,
    /// read again by the unseal-commit, ordered by claim id.
    ///
    /// Call it after [`Self::lock_claims_for_seal_conn`]: a seal and an unseal
    /// both hold the claim while they change its ciphertext, so what this returns
    /// is what [`Self::unseal_claims_conn`] then replaces and deletes. The commit
    /// compares it with what the client decrypted, and takes from it the version
    /// and evidence rows it must cover.
    ///
    /// The mirror of [`Self::seal_commit_rows_conn`], with one asymmetry: seal
    /// covers every PLAINTEXT row that exists, unseal every CIPHERTEXT row. A
    /// version row inserted after the seal has plaintext and no ciphertext;
    /// unseal must neither demand it nor touch it, and reading the encryption
    /// tables makes that true by construction.
    ///
    /// A claim with no ciphertext for this group is ABSENT from the result. The
    /// caller uses that to tell "already unsealed, so a re-delivered commit for it
    /// is a no-op" from "sealed with nothing to cover".
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn unseal_commit_rows_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        claim_ids: &[Uuid],
    ) -> Result<Vec<UnsealManifestItem>, DbError> {
        let heads = sqlx::query_as::<_, UnsealManifestHead>(
            r"
            SELECT ce.claim_id, ce.epoch, ce.encrypted_content,
                   ce.encrypted_labels, ce.encrypted_properties
              FROM public.claim_encryption ce
             WHERE ce.claim_id = ANY($1) AND ce.group_id = $2
             ORDER BY ce.claim_id
            ",
        )
        .bind(claim_ids)
        .bind(group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Self::unseal_manifest_items_conn(conn, heads).await
    }

    /// Add the version and evidence ciphertexts to `heads`. One body serves the
    /// manifest and the commit, so a digest of the one can be compared with a
    /// digest of the other.
    async fn unseal_manifest_items_conn(
        conn: &mut PgConnection,
        heads: Vec<UnsealManifestHead>,
    ) -> Result<Vec<UnsealManifestItem>, DbError> {
        if heads.is_empty() {
            return Ok(Vec::new());
        }
        let claim_ids: Vec<Uuid> = heads.iter().map(|(id, ..)| *id).collect();

        let versions = sqlx::query_as::<_, (Uuid, Uuid, Vec<u8>)>(
            r"
            SELECT cve.claim_id, cve.claim_version_id, cve.encrypted_content
              FROM public.claim_version_encryption cve
             WHERE cve.claim_id = ANY($1)
             ORDER BY cve.claim_id, cve.claim_version_id
            ",
        )
        .bind(&claim_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        let evidence = sqlx::query_as::<_, (Uuid, Uuid, Vec<u8>, Option<Vec<u8>>)>(
            r"
            SELECT e.claim_id, ee.evidence_id, ee.encrypted_content,
                   ee.encrypted_properties
              FROM public.evidence_encryption ee
              JOIN public.evidence e ON e.id = ee.evidence_id
             WHERE e.claim_id = ANY($1)
             ORDER BY e.claim_id, ee.evidence_id
            ",
        )
        .bind(&claim_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        Ok(heads
            .into_iter()
            .map(
                |(claim_id, epoch, content_ct, labels_ct, properties_ct)| UnsealManifestItem {
                    claim_id,
                    epoch,
                    content_ct,
                    labels_ct,
                    properties_ct,
                    versions: versions
                        .iter()
                        .filter(|(cid, ..)| *cid == claim_id)
                        .map(|(_, id, ct)| SealCommitVersion {
                            id: *id,
                            content_ct: ct.clone(),
                        })
                        .collect(),
                    evidence: evidence
                        .iter()
                        .filter(|(cid, ..)| *cid == claim_id)
                        .map(|(_, id, ct, props)| SealCommitEvidence {
                            id: *id,
                            content_ct: ct.clone(),
                            properties_ct: props.clone().unwrap_or_default(),
                        })
                        .collect(),
                },
            )
            .collect())
    }

    /// One claim's content ciphertext at `epoch`, for a client to try its key on:
    /// the lowest claim id among those a plan of this group sealed and the group
    /// still owns. `None` when nothing is sealed at that epoch yet.
    ///
    /// Any plan of the group will do, because the key belongs to the group. The
    /// audit row is required because a ciphertext no seal ceremony wrote need not
    /// be bound to the key the ceremony uses.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn key_check_row_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        epoch: i32,
    ) -> Result<Option<(Uuid, Vec<u8>)>, DbError> {
        sqlx::query_as::<_, (Uuid, Vec<u8>)>(
            r"
            SELECT ce.claim_id, ce.encrypted_content
              FROM public.claim_encryption ce
              JOIN public.claims c ON c.id = ce.claim_id
             WHERE ce.group_id = $1 AND ce.epoch = $2 AND c.owner_group_id = $1
               AND EXISTS (SELECT 1
                             FROM public.privatization_audit a
                             JOIN public.privatization_plans s ON s.id = a.plan_id
                            WHERE a.entity_id = ce.claim_id
                              AND a.action = 'item.seal'
                              AND s.target_group_id = $1)
             ORDER BY ce.claim_id
             LIMIT 1
            ",
        )
        .bind(group_id)
        .bind(epoch)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// THE UNSEAL MUTATION. The mirror of [`Self::seal_claims_conn`].
    ///
    /// Returns the ids it restored.
    ///
    /// # Every statement is bound to `group_id` or to a restored claim
    ///
    /// But for the ledger rows (below), the server cannot verify the plaintext
    /// it is handed: `content_hash` is
    /// BLAKE3 over the CIPHERTEXT on the seal path, the route's unseal-side hash
    /// check is self-consistent by construction, and the key that would settle
    /// the question is one the server never holds. The scoping predicates are
    /// therefore the whole of the protection, and there are two:
    ///
    /// * `claim_encryption.group_id = $6` on the head UPDATE. Not
    ///   belt-and-braces over the caller's plan-membership check: a claim can be
    ///   an item of one group's plan while its ciphertext is bound to another's,
    ///   and only this predicate answers that.
    /// * `t.claim_id` carried through the version and evidence `unnest`es, so a
    ///   row id is addressable only through the claim it actually belongs to.
    ///   Without it, one restored claim in a batch can rewrite another claim's
    ///   version or evidence text.
    ///
    /// # `content_tsv` has no statement, and that is the design
    ///
    /// It is `GENERATED ALWAYS AS (to_tsvector('english', content)) STORED`
    /// (migration 050), so restoring `content` restores it. §6.5.6 says it in
    /// those words: there is no tsvector code path to write.
    ///
    /// # The embedding is NOT restored here
    ///
    /// It cannot be — the server has no embedder on this path and the vector was
    /// destroyed by the seal, not stashed. The caller enqueues an
    /// `embedding_generation` job per restored claim (ops F14), except for a
    /// re-seal, which seals the claim again; until that job
    /// runs, the claim is embedding-less, which the CLAUDE.md audit reports as a
    /// live gap rather than hiding.
    ///
    /// # The signature IS restored
    ///
    /// From the pre-seal stash [`Self::seal_claims_conn`] took (migration
    /// 357), byte for byte, on the claim and on each restored evidence row:
    /// once the plaintext is back the server's signature over the ciphertext
    /// digest no longer describes the row, and the original, over the
    /// plaintext digest, does again. A ciphertext row written without the
    /// stash (`pre_seal_stashed = false`: sealed before 357, or by an older
    /// binary) leaves the row's signature as it is, because that seal never
    /// replaced it. A claim whose signature was REVOKED after the seal took
    /// the stash (a `claim_signature_revocations` row for the sealed form or
    /// for the stashed original) comes back unsigned: restoring would undo the
    /// revocation.
    ///
    /// # The provenance ledger IS restored
    ///
    /// Every ledger row the seal put in its sealed form gets back the payload
    /// and digest the properties carried ([`crate::repos::seal_ledger`]). They
    /// must carry the seal's own signature over them, checked before anything
    /// is written (`DbError::Refused`, state). If they do not cover all of the
    /// rows, the call is refused (`DbError::Conflict`) after its first writes:
    /// the caller must roll back.
    ///
    /// # What unseal does NOT restore
    ///
    /// The deleted extractions. They are stated in the seal preview, and
    /// re-extraction is a separate, explicit operation. Nor the cluster labels,
    /// neighbourhood names, Atlas node labels and Atlas names the seal replaced: the
    /// labelling scripts and the nightly map builds write those again.
    ///
    /// # The ciphertext DELETEs are keyed on what was RESTORED, not on the claim
    ///
    /// A commit that restores a claim's head but omits one of its version rows
    /// must not delete that row's ciphertext: the seal already destroyed the
    /// plaintext, so the ciphertext is the only remaining copy and the deletion
    /// is not reversible by anyone, key or no key. Keying the two derived
    /// DELETEs on the ids actually restored makes the worst case a STRANDED
    /// ciphertext row — still decryptable by a key-holder, out of the unseal
    /// manifest's reach until re-linked — rather than a destroyed one. The
    /// caller additionally refuses an incomplete cover outright
    /// ([`Self::unseal_commit_rows_conn`]), so through the route this branch is
    /// unreachable; it is the repo function being correct on its own terms.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault. A `23514` here is
    /// `claims_content_not_empty` refusing a blank restore; the caller checks
    /// first so this is a backstop.
    pub async fn unseal_claims_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        items: &[UnsealCommitItem],
    ) -> Result<Vec<Uuid>, DbError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        // Ascending claim id, first occurrence kept, and every claim row
        // locked in that order before the head UPDATE (backlog d1818fd0): its
        // `FROM unnest(…)` join locks in planner order, and 206's publicize of
        // the same sealed claims locks by id.
        let mut ordered: Vec<&UnsealCommitItem> = items.iter().collect();
        ordered.sort_by_key(|i| i.claim_id);
        ordered.dedup_by_key(|i| i.claim_id);
        let items = ordered;
        let claim_ids: Vec<Uuid> = items.iter().map(|i| i.claim_id).collect();
        Self::lock_claims_in_id_order_conn(conn, &claim_ids).await?;
        let contents: Vec<String> = items.iter().map(|i| i.content.clone()).collect();
        let hashes: Vec<Vec<u8>> = items.iter().map(|i| i.content_hash.clone()).collect();
        let labels: Vec<serde_json::Value> = items
            .iter()
            .map(|i| serde_json::Value::from(i.labels.clone()))
            .collect();
        // The seal folded the claims' ledger rows into the encrypted properties;
        // split them back out.
        let mut properties: Vec<serde_json::Value> = Vec::with_capacity(items.len());
        let mut carried = std::collections::HashMap::with_capacity(items.len());
        for item in &items {
            let (own, rows) = seal_ledger::split_ledger_rows(&item.properties);
            properties.push(own);
            carried.insert(item.claim_id, rows);
        }
        // Before the first write: the claim rows still name the seal's signer.
        seal_ledger::verify_carried_conn(conn, group_id, &carried).await?;

        // Bounded to rows that carry a ciphertext row BOUND TO THIS GROUP, so an
        // unseal can neither rewrite a claim that was never sealed nor reach a
        // claim sealed under another group's key.
        //
        // The signature comes back from the pre-seal stash (migration 357,
        // backlog aa366aa6), byte for byte, wherever the seal took one: the
        // server's signature over the ciphertext digest no longer describes
        // the row once its plaintext is back. A row sealed without the stash
        // (before 357, or by an older binary) still carries its original
        // signature, so it is left as it is.
        //
        // EXCEPT a revoked one. `POST /claims/:id/revoke-signature` (migration
        // 008's audit table) nulls `claims.signature` and records what it
        // revoked; restoring the stash over that would bring back, verifying,
        // a signature the audit table says is revoked. `revoked` names every
        // claim with a revocation that touched this seal, by either of two
        // arms, and such a claim comes back UNSIGNED (the server's signature
        // over the ciphertext digest never survives unseal):
        //
        //   * `previous_content_hash = c.content_hash`: the sealed form was
        //     revoked. The sealed digest is BLAKE3 of a ciphertext under a
        //     fresh nonce, so it names this seal and no other.
        //   * `previous_signature = ce.pre_seal_signature`: the ORIGINAL was
        //     revoked by a revoke that read the row before the seal replaced
        //     it and nulled it after, leaving the revoked bytes in the stash.
        //     A revoke through migration 498 locks the row before it reads it
        //     and cannot interleave so; this arm covers rows recorded by the
        //     revoke route before 498, whose SELECT took no lock.
        //
        // Neither arm reads a clock: a revoke's `revoked_at` is its own
        // transaction's start, which can precede the seal's.
        //
        // The claim rows are locked above, so a revoke committed before this
        // statement is seen here, and one still in flight nulls whatever this
        // writes once it gets the row. Read on the route's maintenance
        // connection, which row security does not filter.
        let restored: Vec<Uuid> = sqlx::query_scalar::<_, Uuid>(
            r"
            WITH revoked AS (
                SELECT DISTINCT r.claim_id
                  FROM public.claim_signature_revocations r
                  JOIN public.claim_encryption ce
                    ON ce.claim_id = r.claim_id AND ce.group_id = $6
                  JOIN public.claims c ON c.id = r.claim_id
                 WHERE r.claim_id = ANY($1)
                   AND ce.pre_seal_stashed
                   AND (r.previous_content_hash = c.content_hash
                        OR r.previous_signature = ce.pre_seal_signature)
            )
            UPDATE public.claims c
               SET content = t.content,
                   content_hash = t.content_hash,
                   labels = ARRAY(SELECT jsonb_array_elements_text(t.labels)),
                   properties = t.properties,
                   signature = CASE WHEN NOT ce.pre_seal_stashed THEN c.signature
                                    WHEN rv.claim_id IS NOT NULL THEN NULL
                                    ELSE ce.pre_seal_signature END,
                   signer_id = CASE WHEN NOT ce.pre_seal_stashed THEN c.signer_id
                                    WHEN rv.claim_id IS NOT NULL THEN NULL
                                    ELSE ce.pre_seal_signer_id END,
                   updated_at = now()
              FROM unnest($1::uuid[], $2::text[], $3::bytea[], $4::jsonb[], $5::jsonb[])
                AS t(claim_id, content, content_hash, labels, properties)
              JOIN public.claim_encryption ce
                ON ce.claim_id = t.claim_id AND ce.group_id = $6
              LEFT JOIN revoked rv ON rv.claim_id = t.claim_id
             WHERE c.id = t.claim_id
            RETURNING c.id
            ",
        )
        .bind(&claim_ids)
        .bind(&contents)
        .bind(&hashes)
        .bind(&labels)
        .bind(&properties)
        .bind(group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        if restored.is_empty() {
            return Ok(Vec::new());
        }

        // `t.claim_id` is carried alongside the row id, and the UPDATE matches on
        // BOTH. A bare `v.id = t.version_id` would let one claim in the batch
        // address another claim's version row.
        let mut version_ids: Vec<Uuid> = Vec::new();
        let mut version_parents: Vec<Uuid> = Vec::new();
        let mut version_contents: Vec<String> = Vec::new();
        for item in items.iter().filter(|i| restored.contains(&i.claim_id)) {
            for v in &item.versions {
                version_ids.push(v.id);
                version_parents.push(item.claim_id);
                version_contents.push(v.content.clone());
            }
        }
        if !version_ids.is_empty() {
            sqlx::query(
                r"
                UPDATE public.claim_versions v
                   SET content = t.content
                  FROM unnest($1::uuid[], $2::uuid[], $3::text[])
                    AS t(version_id, claim_id, content)
                 WHERE v.id = t.version_id AND v.claim_id = t.claim_id
                ",
            )
            .bind(&version_ids)
            .bind(&version_parents)
            .bind(&version_contents)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        }

        let mut evidence_ids: Vec<Uuid> = Vec::new();
        let mut evidence_parents: Vec<Uuid> = Vec::new();
        let mut evidence_contents: Vec<Option<String>> = Vec::new();
        let mut evidence_props: Vec<serde_json::Value> = Vec::new();
        let mut evidence_urls: Vec<Option<String>> = Vec::new();
        let mut evidence_hashes: Vec<Option<Vec<u8>>> = Vec::new();
        let mut evidence_body_hashes: Vec<Option<Vec<u8>>> = Vec::new();
        for item in items.iter().filter(|i| restored.contains(&i.claim_id)) {
            for e in &item.evidence {
                evidence_ids.push(e.id);
                evidence_parents.push(item.claim_id);
                evidence_contents.push(e.raw_content.clone());
                // The seal folded `evidence.source_url` and `content_hash`
                // into the encrypted properties; split them back out into the
                // columns.
                let split = split_unsealed_evidence_properties(&e.properties);
                evidence_props.push(split.properties);
                evidence_urls.push(split.source_url);
                evidence_hashes.push(split.content_hash);
                evidence_body_hashes.push(
                    e.raw_content
                        .as_ref()
                        .map(|body| blake3::hash(body.as_bytes()).as_bytes().to_vec()),
                );
            }
        }
        if !evidence_ids.is_empty() {
            // The digest, in order: for a row whose body is restored, BLAKE3 of
            // that body, always, so `content_hash` = BLAKE3(`raw_content`)
            // holds whatever the unsealing client carried; else (a body-less,
            // external row) the digest the seal folded into the ciphertext,
            // the only copy of its writer-supplied value; else the column as
            // it is. A body-less row sealed without the fold therefore keeps
            // the sentinel: its digest is not recoverable.
            //
            // Only rows that hold a ciphertext row are restored. After ruling
            // R-78 a sealed claim can also carry another group's row the seal
            // never covered, still in plaintext; an item naming it must not
            // rewrite it. The route's exact-cover check refuses such a commit
            // first; this keeps the mutation correct on its own, as
            // `seal_claims_conn` re-filters by owner.
            //
            // A restored digest may equal a row the same owner wrote on the
            // claim while it was sealed. Evidence has no unique key (migration
            // 171), so both rows stay, as any stored duplicate does; the unseal
            // is not refused.
            //
            // The signature comes back from the pre-seal stash where the
            // seal took one (migration 357), as on the claim.
            sqlx::query(
                r"
                UPDATE public.evidence e
                   SET raw_content = t.raw_content,
                       properties = t.properties,
                       source_url = COALESCE(t.source_url, e.source_url),
                       content_hash = COALESCE(t.body_hash, t.content_hash, e.content_hash),
                       signature = CASE WHEN ee.pre_seal_stashed
                                        THEN ee.pre_seal_signature ELSE e.signature END,
                       signer_id = CASE WHEN ee.pre_seal_stashed
                                        THEN ee.pre_seal_signer_id ELSE e.signer_id END
                  FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::jsonb[], $5::text[],
                              $6::bytea[], $7::bytea[])
                    AS t(evidence_id, claim_id, raw_content, properties, source_url,
                         content_hash, body_hash)
                  JOIN public.evidence_encryption ee ON ee.evidence_id = t.evidence_id
                 WHERE e.id = t.evidence_id AND e.claim_id = t.claim_id
                ",
            )
            .bind(&evidence_ids)
            .bind(&evidence_parents)
            .bind(&evidence_contents)
            .bind(&evidence_props)
            .bind(&evidence_urls)
            .bind(&evidence_hashes)
            .bind(&evidence_body_hashes)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        }

        // The provenance ledger, while the ciphertext rows are still there:
        // migration 519 admits the change only for a sealed record.
        let ledger: Vec<(Uuid, seal_ledger::LedgerRow)> = carried
            .into_iter()
            .filter(|(claim_id, _)| restored.contains(claim_id))
            .flat_map(|(claim_id, c)| c.rows.into_iter().map(move |row| (claim_id, row)))
            .collect();
        seal_ledger::restore_ledger_rows_conn(conn, &restored, &ledger).await?;

        // The ciphertext rows go LAST. `claim_encryption` is the predicate the
        // claims UPDATE above bounds itself on, and it is also what
        // `epigraph_claims_block_widening` reads to refuse a declassification;
        // dropping it before the plaintext is back would open a window in which
        // a sealed claim has neither.
        if !version_ids.is_empty() {
            sqlx::query(
                "DELETE FROM public.claim_version_encryption \
                  WHERE claim_id = ANY($1) AND claim_version_id = ANY($2)",
            )
            .bind(&restored)
            .bind(&version_ids)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        }
        if !evidence_ids.is_empty() {
            sqlx::query(
                r"
                DELETE FROM public.evidence_encryption ee
                 USING public.evidence e
                 WHERE e.id = ee.evidence_id
                   AND e.claim_id = ANY($1)
                   AND ee.evidence_id = ANY($2)
                ",
            )
            .bind(&restored)
            .bind(&evidence_ids)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
        }
        sqlx::query(
            "DELETE FROM public.claim_encryption WHERE claim_id = ANY($1) AND group_id = $2",
        )
        .bind(&restored)
        .bind(group_id)
        .execute(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        Ok(restored)
    }

    /// Which of `claim_ids` are FROZEN ITEMS of this plan.
    ///
    /// A seal-commit names claims; this is what proves each of them is one the
    /// plan actually selected and an operator actually approved. Returning the
    /// intersection rather than a boolean lets the caller name the count in its
    /// refusal without a second round trip, and without echoing the ids of rows
    /// that are not in the plan.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn plan_contains_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        claim_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        if claim_ids.is_empty() {
            return Ok(Vec::new());
        }
        sqlx::query_scalar::<_, Uuid>(
            r"
            SELECT i.entity_id
              FROM public.privatization_plan_items i
             WHERE i.plan_id = $1 AND i.kind = 'claim' AND i.entity_id = ANY($2)
             ORDER BY i.entity_id
            ",
        )
        .bind(plan_id)
        .bind(claim_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Append one `privatization_audit` row per entity for a seal or unseal.
    ///
    /// # It writes `before_sealed` / `after_sealed`, which nothing else does
    ///
    /// Migration 082 created those two columns for exactly this and PR-21 is
    /// their first writer. `record_item_audit_conn`'s projection describes a
    /// TENANCY transition — `before_visibility` to `after_visibility` — and a
    /// seal changes neither: the claim was already `visibility='group'` before
    /// the ceremony began, because 081 refuses to seal a public claim. Reusing
    /// that function would therefore write an audit row asserting a visibility
    /// change that did not occur, which is worse than no row.
    ///
    /// Set-based over the whole batch, for the reason
    /// [`Self::record_item_audit_conn`] gives: 500 round trips inside a
    /// transaction holding the global privatization lock is not an audit trail,
    /// it is a lock-wait.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn record_seal_audit_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        actor_agent_id: Uuid,
        action: &str,
        entity_ids: &[Uuid],
        sealed_after: bool,
        correlation_id: Option<&str>,
    ) -> Result<(), DbError> {
        if entity_ids.is_empty() {
            return Ok(());
        }
        sqlx::query(
            r"
            INSERT INTO public.privatization_audit
                   (plan_id, actor_agent_id, action, kind, entity_id,
                    before_visibility, before_owner_group_id, before_sealed,
                    after_visibility, after_owner_group_id, after_sealed,
                    correlation_id)
            SELECT $1, $2, $3, 'claim', c.id,
                   c.visibility, c.owner_group_id, NOT $5,
                   c.visibility, c.owner_group_id, $5,
                   $6
              FROM public.claims c
             WHERE c.id = ANY($4)
             ORDER BY c.id
            ",
        )
        .bind(plan_id)
        .bind(actor_agent_id)
        .bind(action)
        .bind(entity_ids)
        .bind(sealed_after)
        .bind(correlation_id)
        .execute(&mut *conn)
        .await
        .map(|_| ())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// How many of a group's sealed rows are still bound to a NON-active epoch.
    ///
    /// The reseal handler's completion test (§6.7 point 3). A rotation retires
    /// epoch N and creates N+1 but re-encrypts nothing, so every
    /// `claim_encryption` row stays bound to N through
    /// `claim_encryption_epoch_fkey`. Zero here means the ceremony is finished
    /// and `groups.reseal_required_at` may be cleared; non-zero means it is not,
    /// and no amount of server-side work can make it so.
    ///
    /// # A group with NO active epoch counts every ciphertext row as stale
    ///
    /// The `active` CTE is then empty, `(SELECT epoch FROM active)` is NULL and
    /// `IS DISTINCT FROM NULL` is true for every row, so the flag cannot clear.
    /// That is the intended reading rather than an accident: a group whose only
    /// epochs are `retiring` or `retired` has no key to re-seal ONTO, so the
    /// ceremony genuinely is unfinished. A group that answers a rotation by
    /// unsealing everything still clears, because the count is then zero for
    /// want of rows rather than for want of an epoch.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn stale_epoch_seal_count_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
    ) -> Result<i64, DbError> {
        sqlx::query_scalar::<_, i64>(
            r"
            WITH active AS (
                SELECT e.epoch FROM public.group_key_epochs e
                 WHERE e.group_id = $1 AND e.status = 'active'
                 ORDER BY e.epoch DESC LIMIT 1
            )
            SELECT (SELECT count(*) FROM public.claim_encryption ce
                     WHERE ce.group_id = $1
                       AND ce.epoch IS DISTINCT FROM (SELECT epoch FROM active))
                 + (SELECT count(*) FROM public.claim_version_encryption cve
                     WHERE cve.group_id = $1
                       AND cve.epoch IS DISTINCT FROM (SELECT epoch FROM active))
                 + (SELECT count(*) FROM public.evidence_encryption ee
                     WHERE ee.group_id = $1
                       AND ee.epoch IS DISTINCT FROM (SELECT epoch FROM active))
            ",
        )
        .bind(group_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Which of `claim_ids` a re-seal for `group_id` could not seal again: a
    /// claim the group does not own, or one whose ciphertext is bound to another
    /// group's key. In id order. An id that names no claim counts as one.
    ///
    /// Under [`Self::lock_claims_for_seal_conn`] the answer about ownership
    /// holds until the transaction ends.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn not_resealable_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        claim_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar::<_, Uuid>(
            r"
            SELECT t.id
              FROM unnest($1::uuid[]) AS t(id)
              LEFT JOIN public.claims c ON c.id = t.id
              LEFT JOIN public.claim_encryption ce ON ce.claim_id = t.id
             WHERE c.owner_group_id IS DISTINCT FROM $2
                OR (ce.claim_id IS NOT NULL AND ce.group_id IS DISTINCT FROM $2)
             ORDER BY t.id
            ",
        )
        .bind(claim_ids)
        .bind(group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Which of `claim_ids` carry a ciphertext bound to another group's key than
    /// `group_id`'s, in id order. A seal-commit and an unseal-commit for
    /// `group_id` can do nothing to such a claim, and it is not in the state
    /// either of them asks for.
    ///
    /// Under [`Self::lock_claims_for_seal_conn`] the answer holds until the
    /// transaction ends: a seal takes the same lock first.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn sealed_for_another_group_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        claim_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar::<_, Uuid>(
            r"
            SELECT ce.claim_id
              FROM public.claim_encryption ce
             WHERE ce.claim_id = ANY($1) AND ce.group_id IS DISTINCT FROM $2
             ORDER BY ce.claim_id
            ",
        )
        .bind(claim_ids)
        .bind(group_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// The claims a re-seal for `group_id` opened and nothing has sealed since,
    /// in id order; with `plan_id`, only those that plan opened.
    ///
    /// Read from the audit: a claim whose latest seal, unseal or re-seal row
    /// under a plan of this group is [`RESEAL_OPEN_ACTION`], that carries no
    /// ciphertext and that the group still owns. A claim that changed owner is
    /// its new group's to seal, and counts here again only if it comes back. A
    /// plain unseal writes another action, and a reverted plan has released its
    /// claims, so neither is counted.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn left_open_by_reseal_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
        plan_id: Option<Uuid>,
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar::<_, Uuid>(
            r"
            SELECT o.entity_id
              FROM (SELECT DISTINCT ON (a.entity_id)
                           a.entity_id, a.action, a.plan_id, s.state
                      FROM public.privatization_audit a
                      JOIN public.privatization_plans s ON s.id = a.plan_id
                     WHERE s.target_group_id = $1
                       AND a.action IN ('item.seal', 'item.unseal', $3)
                     ORDER BY a.entity_id, a.id DESC) o
              JOIN public.claims c ON c.id = o.entity_id
             WHERE o.action = $3
               AND c.owner_group_id = $1
               AND o.state <> 'reverted'
               AND ($2::uuid IS NULL OR o.plan_id = $2)
               AND NOT EXISTS (SELECT 1 FROM public.claim_encryption ce
                                WHERE ce.claim_id = o.entity_id)
             ORDER BY o.entity_id
            ",
        )
        .bind(group_id)
        .bind(plan_id)
        .bind(RESEAL_OPEN_ACTION)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Whether a seal keeps the text of `claim_id` from the embedding provider:
    /// the claim is sealed, or it is open and due to be sealed. The drain's
    /// embedding jobs ask it when they read a text and again before they send it.
    /// The rule is [`seal_holds_text_sql`].
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn seal_holds_text_conn(
        conn: &mut PgConnection,
        claim_id: Uuid,
    ) -> Result<bool, DbError> {
        sqlx::query_scalar::<_, bool>(&format!("SELECT {}", seal_holds_text_sql("$1")))
            .bind(claim_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// Those of `evidence_ids` whose kind is embedded
    /// ([`crate::evidence_embedding_text`]), in the order given: the rows an
    /// unseal queues a vector for.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn embedded_evidence_conn(
        conn: &mut PgConnection,
        evidence_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar::<_, Uuid>(
            r"
            SELECT e.id
              FROM unnest($1::uuid[]) WITH ORDINALITY AS t(id, n)
              JOIN public.evidence e ON e.id = t.id
             WHERE e.evidence_type = $2
             ORDER BY t.n
            ",
        )
        .bind(evidence_ids)
        .bind(crate::EMBEDDED_EVIDENCE_TYPE)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Is `group_id` flagged for a re-seal that nothing holds up any more?
    ///
    /// The re-seal check is queued by a seal or an unseal. A claim left open can
    /// also stop counting without either, by changing owner, so the unseal
    /// manifest asks this and queues the check itself. It decides nothing: the
    /// check measures again before it clears the flag.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn reseal_check_due_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
    ) -> Result<bool, DbError> {
        let flagged = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM public.groups g
                             WHERE g.id = $1 AND g.reseal_required_at IS NOT NULL)",
        )
        .bind(group_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Ok(flagged
            && Self::stale_epoch_seal_count_conn(conn, group_id).await? == 0
            && Self::left_open_by_reseal_conn(conn, group_id, None)
                .await?
                .is_empty())
    }

    /// Clear `groups.reseal_required_at`.
    ///
    /// **The only writer of that column back to NULL.** PR-20's rotation sets
    /// it and deliberately does not clear it, because rotation moves no
    /// `claim_encryption` row; clearing it on rotation would report a re-seal
    /// that did not happen. Its one caller is
    /// `epigraph_jobs::privatization::PrivatizationResealHandler`, which calls
    /// it only after [`Self::stale_epoch_seal_count_conn`] returns zero and
    /// [`Self::left_open_by_reseal_conn`] returns nothing.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn clear_reseal_required_conn(
        conn: &mut PgConnection,
        group_id: Uuid,
    ) -> Result<u64, DbError> {
        sqlx::query(
            r"
            UPDATE public.groups g
               SET reseal_required_at = NULL, updated_at = now()
             WHERE g.id = $1 AND g.reseal_required_at IS NOT NULL
            ",
        )
        .bind(group_id)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Enqueue the apply/revert job, on the connection that flipped the plan.
    ///
    /// # Why the route enqueues through a repo function and not through the job
    /// queue's own client
    ///
    /// FINAL-PLAN §6.5.5 says it plainly — "the route enqueues through a repo
    /// function on the maintenance pool" — and the reason is that the state flip
    /// and the enqueue must be ONE transaction. Split across two connections, a
    /// crash between them leaves either a plan in `applying` that no job will
    /// ever pick up (a 202 that never happens) or a job for a plan that was
    /// never flipped (which the handler refuses on condition 1, correctly, but
    /// noisily and after the fact).
    ///
    /// # Plain enqueue, never deduplicated by `job_type`
    ///
    /// A dedup that guards on `job_type` plus `state = 'pending'`
    /// (`PostgresJobQueue::enqueue_unique_pending`, whose one caller is the
    /// operator CLI `enqueue_job --unique`, which refuses the privatization
    /// kinds) discriminates nothing about the payload, so a second plan's apply would
    /// be silently dropped while the first is queued. A privatization that
    /// reports 202 and never runs is the failure this function's shape refuses.
    ///
    /// # `max_attempts` IS AN ATTEMPT BUDGET, NOT A COUNT OF RETRIES AFTER THE
    /// FIRST
    ///
    /// It is written to `jobs.max_retries`. Both runners (the drain's
    /// `JobRunner::process_job` and `JobRunner::start`'s loop) evaluate
    /// `job.retry_count >= job.max_retries` BEFORE they call `handler.handle`,
    /// and mark the job `failed` when it holds. So the row's invariant at first
    /// dequeue is `retry_count < max_retries`, and a row inserted with `(0, 0)`
    /// is failed without the handler ever running — a 202 that never happens,
    /// which is the failure this function's shape exists to refuse. A value
    /// below 1 is therefore refused here.
    ///
    /// The callers pass one of two budgets:
    ///
    /// * [`PRIVATIZATION_JOB_ATTEMPTS`] (1) for the apply, revert and reseal
    ///   jobs: what `JobHandler::max_retries() = 0` means on those handlers,
    ///   exactly ONE attempt, no ladder. Recovery from a partial apply is the
    ///   stale-job reaper re-dispatching, which re-runs the full re-validation,
    ///   not a retry into the same lock timeout.
    /// * [`EMBEDDING_RESTORE_JOB_ATTEMPTS`] for the unseal's
    ///   `embedding_generation` jobs, whose failures are mostly transient
    ///   provider errors and whose handler is idempotent (backlog 1320b4e3).
    ///
    /// (`JobHandler::max_retries` is not consulted by either runner — the
    /// row's column is the only load-bearing number — which is why the budget
    /// is spelled out here rather than inferred.)
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault. A `42501` here is migration 077's
    /// `jobs_app` policy refusing the connection, which is the answer for every
    /// role but the maintenance one.
    pub async fn enqueue_job_conn(
        conn: &mut PgConnection,
        job_type: &str,
        payload: &serde_json::Value,
        max_attempts: i32,
    ) -> Result<Uuid, DbError> {
        if max_attempts < 1 {
            return Err(DbError::InvalidData {
                reason: format!(
                    "a job enqueued with max_attempts = {max_attempts} would be failed before \
                     its handler runs; the budget is at least 1"
                ),
            });
        }
        sqlx::query_scalar::<_, Uuid>(
            r#"
            INSERT INTO public.jobs
                   (id, job_type, payload, state, retry_count, max_retries,
                    created_at, updated_at)
            VALUES (gen_random_uuid(), $1, $2, 'pending', 0, $3, now(), now())
            RETURNING id
            "#,
        )
        .bind(job_type)
        .bind(payload)
        .bind(max_attempts)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// The entity ids of a plan's items in `state='applied'`.
    ///
    /// The seed set of the post-apply drift rescan, and the ONLY place in this
    /// module where a bare `Vec<Uuid>` of plan items leaves a function without
    /// an actor's viewer in sight. That is sound for exactly one reason and it
    /// is worth being explicit about: its single caller is a JOB HANDLER, which
    /// has no requesting principal to filter against, and the ids' only
    /// destinations are `privatization_plans.drift_ids`, the frozen item set of
    /// a follow-up plan, and `privatization_audit` — three `FORCE`-protected
    /// tables that are read back through a policy. They do not reach a response
    /// body. A request-path caller that wanted this list would need
    /// [`Self::load_plan_items_conn`] and the rendering pass instead.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn applied_entity_ids_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar::<_, Uuid>(
            r#"
            SELECT i.entity_id
              FROM public.privatization_plan_items i
             WHERE i.plan_id = $1 AND i.kind = 'claim' AND i.state = 'applied'
             ORDER BY i.entity_id
            "#,
        )
        .bind(plan_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Per-state item counts, for `GET /plans/:id`'s live progress block.
    ///
    /// Discharges the apply-time half of `F-PR18b-preview-schema-is-a-subset`:
    /// §6.5.7 gives that row "preview + live progress", and progress is the
    /// cursor plus this histogram. Counts only — the entity ids behind them are
    /// [`Self::load_plan_items_conn`]'s, and reach the wire only through
    /// [`Self::visible_previews`].
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn item_state_counts_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<BTreeMap<String, i64>, DbError> {
        let rows = sqlx::query_as::<_, (String, i64)>(
            r#"
            SELECT i.state, count(*)
              FROM public.privatization_plan_items i
             WHERE i.plan_id = $1
             GROUP BY i.state
             ORDER BY i.state
            "#,
        )
        .bind(plan_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Ok(rows.into_iter().collect())
    }

    /// The items a plan left as they stood: how many by [`SkipReason`], and how
    /// many of them are claims that are public NOW.
    ///
    /// The second number is what a plan's terminal state cannot say. `applied`
    /// means the run decided every item, and a row that changed after the
    /// preview is decided by leaving it, public if it was public.
    ///
    /// Counts only, for the actor's stamped connection like
    /// [`Self::item_state_counts_conn`]. Every session reads a public claim, so
    /// the row policy on `claims` does not narrow the second number.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn skipped_item_counts_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<SkippedItemCounts, DbError> {
        let rows: Vec<(Option<String>, i64, i64)> = sqlx::query_as(
            r#"
            SELECT i.error, count(*), count(*) FILTER (WHERE c.visibility = 'public')
              FROM public.privatization_plan_items i
              LEFT JOIN public.claims c ON c.id = i.entity_id AND i.kind = 'claim'
             WHERE i.plan_id = $1 AND i.state = 'skipped'
             GROUP BY i.error
            "#,
        )
        .bind(plan_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        let mut out = SkippedItemCounts::default();
        for (error, items, public) in rows {
            let key = SkipReason::ALL
                .into_iter()
                .find(|r| Some(r.text()) == error.as_deref())
                .map_or("other", SkipReason::key);
            *out.by_reason.entry(key.to_string()).or_default() += items;
            out.still_public += public;
        }
        Ok(out)
    }

    /// Has the plan been dispatched again since the dispatch `correlation_id`
    /// names? True only for a correlation id this plan's own trail holds with a
    /// newer `plan.dispatch` row after it; an id the trail does not know is
    /// `false`, and is the handler's to refuse.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn dispatch_superseded_conn(
        conn: &mut PgConnection,
        plan_id: Uuid,
        correlation_id: &str,
    ) -> Result<bool, DbError> {
        sqlx::query_scalar(
            r#"
            SELECT EXISTS (
                SELECT 1
                  FROM public.privatization_audit mine
                  JOIN public.privatization_audit newer
                    ON newer.plan_id = mine.plan_id AND newer.action = 'plan.dispatch'
                   AND newer.id > mine.id
                 WHERE mine.plan_id = $1 AND mine.action = 'plan.dispatch'
                   AND mine.correlation_id = $2)
            "#,
        )
        .bind(plan_id)
        .bind(correlation_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Append one PLAN-level row to `privatization_audit`.
    ///
    /// The table is append-only by three independent controls (082's
    /// `privatization_audit_no_mutate` trigger, its `REVOKE UPDATE, DELETE`, and
    /// the absence of an UPDATE or DELETE policy), so there is nothing here that
    /// can rewrite history — only add to it.
    ///
    /// FINAL-PLAN §6.5.5: "Every refusal writes `privatization_audit(action=
    /// 'plan.abort')` and sets `state='failed'`." Both halves are the caller's
    /// to sequence; this is the first half's primitive.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn record_plan_audit_conn(
        conn: &mut PgConnection,
        entry: PlanAuditEntry<'_>,
    ) -> Result<(), DbError> {
        sqlx::query(
            r#"
            INSERT INTO public.privatization_audit
                   (plan_id, actor_agent_id, action, kind, entity_id,
                    plan_digest, correlation_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(entry.plan_id)
        .bind(entry.actor_agent_id)
        .bind(entry.action)
        .bind(entry.kind)
        .bind(entry.entity_id)
        .bind(entry.plan_digest)
        .bind(entry.correlation_id)
        .execute(&mut *conn)
        .await
        .map(|_| ())
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Append one audit row PER ITEM in a batch, set-based.
    ///
    /// The before/after tenancy pair is read from `privatization_plan_items` and
    /// `claims` in the SAME statement, so the audit row describes the rows as
    /// the database holds them rather than as Rust believed them to be. A
    /// row-at-a-time loop over 50 items would also be 50 round trips inside a
    /// transaction holding the global privatization lock.
    ///
    /// Which projection, and therefore which side of the tenancy write this must
    /// be called on, is [`ItemAuditDirection`]'s doc.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn record_item_audit_conn(
        conn: &mut PgConnection,
        batch: ItemAuditBatch<'_>,
    ) -> Result<u64, DbError> {
        if batch.entity_ids.is_empty() {
            return Ok(0);
        }
        // Both fragments are compile-time literals chosen by an enum; nothing a
        // caller supplies reaches the statement text.
        let (pair, stamp) = match batch.direction {
            ItemAuditDirection::Apply => (
                "i.before_visibility, i.before_owner_group_id, c.visibility, c.owner_group_id",
                "",
            ),
            ItemAuditDirection::Skip => (
                "c.visibility, c.owner_group_id, c.visibility, c.owner_group_id",
                "",
            ),
            ItemAuditDirection::Revert => (
                "c.visibility, c.owner_group_id, i.before_visibility, i.before_owner_group_id",
                "AND c.visibility = 'group' AND c.owner_group_id = $6",
            ),
        };
        let sql = format!(
            "INSERT INTO public.privatization_audit
                    (plan_id, actor_agent_id, action, kind, entity_id,
                     before_visibility, before_owner_group_id,
                     after_visibility, after_owner_group_id, correlation_id)
             SELECT $1, $2, $3, 'claim', i.entity_id, {pair}, $5
               FROM public.privatization_plan_items i
               JOIN public.claims c ON c.id = i.entity_id
              WHERE i.plan_id = $1 AND i.kind = 'claim' AND i.entity_id = ANY($4) {stamp}"
        );
        let mut query = sqlx::query(&sql)
            .bind(batch.plan_id)
            .bind(batch.actor_agent_id)
            .bind(batch.action)
            .bind(batch.entity_ids)
            .bind(batch.correlation_id);
        if batch.direction == ItemAuditDirection::Revert {
            query = query.bind(batch.target_group_id);
        }
        query
            .execute(&mut *conn)
            .await
            .map(|r| r.rows_affected())
            .map_err(|source| DbError::QueryFailed { source })
    }

    /// One page of `privatization_audit`, through migration 083's read policy.
    ///
    /// # This must be given a STAMPED APP connection
    ///
    /// `privatization_audit` has no `visibility` column; its tenancy IS 083's
    /// `privatization_audit_read` policy, which admits plan-level rows to any
    /// instance admin and entity-level rows only where the caller administers
    /// the plan's target group. That resolves through a sub-select over
    /// `privatization_plans`, which migration 087's own SELECT policy filters —
    /// so the scoping is two policies deep and BOTH are properties of the
    /// connection. On the maintenance connection `epigraph_bypass()` is true and
    /// this becomes the instance-wide oracle §6.5.8 argues against.
    ///
    /// Of the links an apply recorded ([`Self::record_public_links_conn`]) only
    /// those it found public are shown. The others were private already: the target
    /// group's admins need not be able to read them, and only a revert or a later
    /// plan has a use for the row.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn load_audit_conn(
        conn: &mut PgConnection,
        query: AuditQuery,
    ) -> Result<Vec<AuditRow>, DbError> {
        sqlx::query_as::<_, AuditRow>(
            r#"
            SELECT a.id, a.plan_id, a.actor_agent_id, a.action, a.kind, a.entity_id,
                   a.before_visibility, a.after_visibility, a.correlation_id, a.created_at
              FROM public.privatization_audit a
             WHERE ($1::uuid IS NULL OR a.plan_id = $1)
               AND ($2::uuid IS NULL OR a.entity_id = $2)
               AND ($3::timestamptz IS NULL OR a.created_at >= $3)
               AND (a.action NOT IN ('edge.apply', 'edge.found')
                    OR a.before_visibility = 'public')
             ORDER BY a.created_at DESC, a.id DESC
             LIMIT $4
            "#,
        )
        .bind(query.plan_id)
        .bind(query.entity_id)
        .bind(query.since)
        .bind(query.limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
    }

    /// Persist the post-apply drift rescan as a follow-up plan in `previewed`.
    ///
    /// FINAL-PLAN §6.5.5's sec-F9 fix. The rescan's answer to what the frozen
    /// selection does not cover is a NEW plan against the same target group, in
    /// `previewed`, so an operator reviews and applies it through the ordinary
    /// four-eyes surface rather than the handler privatizing rows nobody
    /// selected.
    ///
    /// # It lives in this crate and not in the handler, on purpose
    ///
    /// Building the follow-up needs [`UnfilteredSelection::from_selected`],
    /// which is a test-only escape hatch fenced off from the request path by
    /// `locked_decisions.rs::d4_the_request_path_reaches_privatization_only_through_the_composed_entry_point`.
    /// Doing it here keeps the hatch inside the module that owns it instead of
    /// spreading it to a crate that lint does not scan.
    ///
    /// Migration 081's plan guard fires on the INSERT, so a target group that
    /// has since lost its admin plurality refuses the follow-up rather than
    /// silently creating one nobody can approve.
    ///
    /// # `authors_losing_count` IS COMPUTED, NOT ASSERTED
    ///
    /// That column is not bookkeeping. Three independent gates key on
    /// `authors_losing_count > 0` — `routes/privatization.rs::apply_plan`'s
    /// second-approver `428`, the handler's re-validation condition 2, and
    /// condition 5's `acknowledge_author_loss` requirement — and `mode` is
    /// inherited from the source plan. A follow-up written with a hardcoded zero
    /// would route a plan that costs authors access to their own claims through
    /// the single-approver path, which is the one shape the four-eyes rule
    /// exists to refuse. So this runs the same
    /// [`Self::authors_losing_own_claims`] pass `create_plan` runs, under the
    /// bypass viewer the rescan already holds, and a fault there refuses the
    /// follow-up rather than downgrading it.
    ///
    /// The `selector` describes the DRIFT SET rather than an empty seed list,
    /// because the follow-up's review surface is the four-eyes surface: an
    /// operator asked to approve it must be able to see what it covers.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault, including the guard's `RAISE`.
    pub async fn create_followup_drift_plan_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        source: &PlanRow,
        drift: &[SelectedClaim],
        created_by: Uuid,
    ) -> Result<Option<Uuid>, DbError> {
        if drift.is_empty() {
            return Ok(None);
        }
        let selection = UnfilteredSelection::from_selected(drift.to_vec());
        let digest = selection.digest();
        let authors_losing = selection
            .authors_losing_own_claims(&mut *conn, viewer, source.target_group_id)
            .await?;
        let selector = serde_json::json!({
            "seeds": { "ids": { "claims": selection.ids() } },
            "origin": { "drift_rescan_of": source.id },
        });
        let (plan_id, _) = Self::create_previewed_plan(
            &mut *conn,
            NewPlan {
                mode: &source.mode,
                target_group_id: source.target_group_id,
                selector: &selector,
                on_conflict: &source.on_conflict,
                pad_to: source.pad_to,
                created_by,
                plan_digest: &digest,
                item_count: i32::try_from(selection.item_count()).unwrap_or(i32::MAX),
                authors_losing_count: i32::try_from(authors_losing).unwrap_or(i32::MAX),
            },
        )
        .await?;
        selection.freeze_into(&mut *conn, plan_id).await?;
        Ok(Some(plan_id))
    }

    /// The post-apply restatement-tier drift rescan (sec F9).
    ///
    /// One hop out from the applied set along the RESTATEMENT tier only, plus
    /// the mandatory content-lineage hull over the result, minus everything the
    /// plan already covers. What is left is a claim that restates private
    /// content and is not itself private.
    ///
    /// # Depth 1, restatement tier, and nothing wider
    ///
    /// §6.5.5 says "re-run the closure at depth 1 over the applied set,
    /// restricted to the restatement tier, plus `epigraph_content_lineage_hull`
    /// over the applied ids". A wider rescan would report every claim that
    /// merely CITES a private one, which is not a leak and would make the
    /// follow-up plan an ever-growing privatization of the corpus.
    ///
    /// # It goes through the repo hull, not the SQL function
    ///
    /// `F-PR18a-hull-sibling-arm-is-one-hop` is closed at THIS layer — the
    /// re-seeding loop in [`Self::select_content_lineage_hull`] — and not in the
    /// DDL, so a caller that reached `epigraph_content_lineage_hull` directly
    /// would re-open it. This calls the repo function.
    ///
    /// # Authority
    ///
    /// `viewer` is the BYPASS viewer, for the reason every selection function
    /// takes one: a rescan narrowed to what someone can see reports less drift
    /// than exists. There is NO ACTOR VIEWER on this path at all — a job handler
    /// has no requesting principal — and the answer to
    /// `F-PR18a-selection-functions-are-invoker-bound-only-on-a-stamped-connection`'s
    /// second question is therefore that the returned ids are NOT re-filtered
    /// before leaving this function. They do not leave the process: their only
    /// destinations are `privatization_plans.drift_ids`, the frozen item set of
    /// the follow-up plan, and `privatization_audit`. All three are
    /// `FORCE`-protected tables read back through a policy.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal`] for a bad request; [`DbError`] for a query fault.
    pub async fn restatement_drift_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        applied: &[Uuid],
        node_cap: i32,
    ) -> Result<Vec<SelectedClaim>, SelectionError> {
        if applied.is_empty() {
            return Ok(Vec::new());
        }
        let edge_types: Vec<String> = RESTATEMENT_EDGE_TYPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let closure = Self::select_closure(
            conn,
            viewer,
            ClosureRequest {
                seeds: applied,
                edge_types: &edge_types,
                direction: ClosureDirection::Both,
                max_depth: 1,
                node_cap,
            },
        )
        .await?;
        let hulled = Self::select_content_lineage_hull(conn, viewer, &closure, node_cap).await?;

        let already: std::collections::BTreeSet<Uuid> = applied.iter().copied().collect();
        let candidates: Vec<Uuid> = hulled
            .iter()
            .map(|c| c.claim_id)
            .filter(|id| !already.contains(id))
            .collect();
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        // STILL PUBLIC is the whole question. A candidate that is already
        // `group` is not drift — it may be private for an unrelated reason, and
        // re-privatizing it into this plan's target group would be a seizure the
        // operator did not ask for.
        let sql = viewer.splice(
            r#"
            SELECT c.id
              FROM public.claims c
             WHERE c.id = ANY($1)
               AND c.visibility = 'public'
               /* {VISIBILITY:c} */
             ORDER BY c.id
            "#,
            2,
        );
        let mut query = sqlx::query_scalar::<_, Uuid>(&sql).bind(&candidates);
        if let Some(groups) = viewer.group_bind() {
            query = query.bind(groups);
        }
        let still_public: std::collections::BTreeSet<Uuid> = query
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?
            .into_iter()
            .collect();

        Ok(hulled
            .into_iter()
            .filter(|c| still_public.contains(&c.claim_id))
            .collect())
    }

    // =====================================================================
    // The frozen-set digest.
    // =====================================================================

    /// BLAKE3 over the sorted `(kind, entity_id)` pairs of a selection.
    ///
    /// FINAL-PLAN §6.5.1 makes the selection a PERSISTED object rather than a
    /// stateless request: an apply re-states this digest and is refused if the
    /// selection has moved underneath it. The sort is what makes the digest a
    /// property of the SET and not of the order a particular query returned it
    /// in, so two previews of an unchanged corpus agree.
    ///
    /// The separator bytes matter: without them `("claim", "ab") ("c", …)` and
    /// `("claimc", …)` would hash identically.
    ///
    /// # It covers the SELECTION SET and nothing else
    ///
    /// Not `target_group_id`, not `mode`, not `on_conflict`, not `pad_to`. Two
    /// plans over the same entities that would move them into different groups,
    /// or one `restrict` and one `seal`, hash identically. So this value is a
    /// staleness check on the selection — "has the corpus moved underneath the
    /// plan?" — and it is **not a plan identity**. An approval must bind to
    /// `privatization_plans.id`; a slice that binds an approval to this digest
    /// would let an approval of one plan authorise a different one.
    #[must_use]
    pub fn plan_digest(items: &[(String, Uuid)]) -> [u8; 32] {
        let mut sorted: Vec<&(String, Uuid)> = items.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        sorted.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

        let mut hasher = blake3::Hasher::new();
        for (kind, id) in sorted {
            hasher.update(kind.as_bytes());
            hasher.update(&[0x1f]);
            hasher.update(id.as_bytes());
            hasher.update(&[0x1e]);
        }
        *hasher.finalize().as_bytes()
    }
}

// =========================================================================
// THE TYPE-LEVEL SPLIT.
// =========================================================================

/// The selection pass's output, in a shape a request handler cannot read ids
/// out of.
///
/// This closes the obligation the module doc used to owe: `SelectedClaim` and
/// `ItemPreview` both carry a bare `Uuid`, so nothing stopped a handler that had
/// run the UNFILTERED pass from serialising its ids. The field below is private,
/// there is no `Deref`, no `AsRef`, no `ids()`, and no `IntoIterator`. Every
/// method that can produce an entity id either takes the ACTOR's `Viewer` or
/// writes into a `FORCE`-protected table and returns a count.
///
/// [`Self::into_selected`] and [`Self::from_selected`] are the TWO unguarded
/// exits and exist for tests. The request path is held off both by
/// `crates/epigraph-db/tests/locked_decisions.rs::d4_the_request_path_reaches_privatization_only_through_the_composed_entry_point`,
/// a source lint, because the tests that legitimately need them live in a
/// different crate and so cannot be served by Rust visibility. An earlier
/// revision of this doc named a file that has never existed
/// (`crates/epigraph-api/tests/privatization_route_surface.rs`) while the
/// module-level doc named the real one, so a reader auditing whether the escape
/// hatches are still fenced would have found nothing and could reasonably have
/// concluded the fence was dropped.
#[derive(Debug, Clone)]
pub struct UnfilteredSelection {
    items: Vec<SelectedClaim>,
}

impl UnfilteredSelection {
    /// How many entities the plan would privatize.
    ///
    /// This is a COUNT and is NOT re-filtered against the actor — re-filtering
    /// it would report a plan smaller than the one that will be applied.
    #[must_use]
    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    /// Whether the selection is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// `depth -> count`, the preview's `counts.by_depth`.
    #[must_use]
    pub fn by_depth(&self) -> BTreeMap<i32, i64> {
        let mut out = BTreeMap::new();
        for item in &self.items {
            *out.entry(item.depth).or_insert(0) += 1;
        }
        out
    }

    /// How many items are seeds (`depth == 0`).
    #[must_use]
    pub fn seed_count(&self) -> usize {
        self.items.iter().filter(|i| i.depth == 0).count()
    }

    /// How many items the mandatory hull contributed.
    #[must_use]
    pub fn hull_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.via.starts_with("hull:"))
            .count()
    }

    /// BLAKE3 over the frozen `(kind, entity_id)` set.
    ///
    /// Every item this module selects is a `claim`; the kind is spelled out so
    /// the digest is stable when a later slice adds `evidence` items.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let pairs: Vec<(String, Uuid)> = self
            .items
            .iter()
            .map(|i| ("claim".to_string(), i.claim_id))
            .collect();
        PrivatizationRepository::plan_digest(&pairs)
    }

    /// Boundary-edge counts by relationship, unfiltered.
    ///
    /// A COUNT, so it is safe to show to any authorized caller. See
    /// [`PrivatizationRepository::boundary_edge_counts`] for what it excludes —
    /// the honest name for this subtotal is `boundary_edges.claim_to_claim`.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn boundary_edge_counts(
        &self,
        conn: &mut PgConnection,
        viewer: &Viewer,
    ) -> Result<Vec<BoundaryEdgeCount>, DbError> {
        PrivatizationRepository::boundary_edge_counts(conn, viewer, &self.ids()).await
    }

    /// How many distinct authors would lose access to their own claims.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn authors_losing_own_claims(
        &self,
        conn: &mut PgConnection,
        viewer: &Viewer,
        target_group_id: Uuid,
    ) -> Result<i64, DbError> {
        PrivatizationRepository::authors_losing_own_claims(
            conn,
            viewer,
            &self.ids(),
            target_group_id,
        )
        .await
    }

    /// Which NOT-traversed relationships would have extended the selection.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn omitted_edge_types(
        &self,
        conn: &mut PgConnection,
        viewer: &Viewer,
        traversed: &[String],
    ) -> Result<Vec<OmittedEdgeTypeWarning>, DbError> {
        PrivatizationRepository::omitted_edge_types(conn, viewer, &self.ids(), traversed).await
    }

    /// The `sample` block: items the ACTOR can read, stratified by depth.
    ///
    /// `viewer` is the actor's own and a bypass viewer is refused, by
    /// [`PrivatizationRepository::visible_previews`].
    ///
    /// # The stratification happens BEFORE the rendering pass, and that is a
    /// bound rather than a bias
    ///
    /// A selection may hold up to [`MAX_NODE_CAP`] items and each preview
    /// carries [`PREVIEW_CHARS`] of content, so rendering the whole set to pick
    /// twenty-five of it would move a quarter of a gigabyte to discard almost
    /// all of it. Instead a depth-stratified candidate window of
    /// [`SAMPLE_CANDIDATE_WINDOW`] ids is drawn first, round-robin across depth
    /// bands so no band is starved, and only that window is rendered.
    ///
    /// The consequence, stated rather than hidden: the sample can come back
    /// SHORTER than `sample_size` even when the actor could read more of the
    /// selection, because the window may be mostly invisible to them. That is
    /// the right direction — a short sample understates, and the decision-
    /// relevant figures are the counts, which are complete. It is NOT the
    /// number the preview reports as `not_visible_to_actor`; that one is
    /// [`Self::visible_count`], measured over the WHOLE selection.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal::BypassViewerInRenderingPass`] for a bypass viewer;
    /// [`DbError`] for a query fault.
    pub async fn render_previews(
        &self,
        conn: &mut PgConnection,
        viewer: &Viewer,
        sample_size: usize,
    ) -> Result<Vec<ItemPreview>, SelectionError> {
        if sample_size == 0 {
            return Ok(Vec::new());
        }
        let window = self.stratified_window(SAMPLE_CANDIDATE_WINDOW);
        let mut rendered = PrivatizationRepository::visible_previews(conn, viewer, &window).await?;
        rendered.truncate(sample_size);
        Ok(rendered)
    }

    /// The `boundary_edges.sample` block: boundary edge ids the ACTOR can read.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal::BypassViewerInRenderingPass`] for a bypass viewer;
    /// [`DbError`] for a query fault.
    pub async fn render_boundary_edges(
        &self,
        conn: &mut PgConnection,
        viewer: &Viewer,
        limit: i64,
    ) -> Result<Vec<Uuid>, SelectionError> {
        PrivatizationRepository::visible_boundary_edges(conn, viewer, &self.ids(), limit).await
    }

    /// How many selected items the ACTOR can read.
    ///
    /// The preview reports `item_count() - visible_count()` as
    /// `not_visible_to_actor`: a number, never a list. This is the production
    /// half of a subtraction that used to exist only in a test body.
    ///
    /// # Errors
    ///
    /// [`SelectionRefusal::BypassViewerInRenderingPass`] for a bypass viewer;
    /// [`DbError`] for a query fault.
    pub async fn visible_count(
        &self,
        conn: &mut PgConnection,
        viewer: &Viewer,
    ) -> Result<i64, SelectionError> {
        PrivatizationRepository::count_visible(conn, viewer, &self.ids()).await
    }

    /// This selection minus `ids`: what stays selected when a plan's conflicts
    /// are skipped. For the boundary survey only; the frozen set keeps them.
    #[must_use]
    pub fn without(&self, ids: &[Uuid]) -> Self {
        let drop: std::collections::BTreeSet<Uuid> = ids.iter().copied().collect();
        Self {
            items: self
                .items
                .iter()
                .filter(|i| !drop.contains(&i.claim_id))
                .cloned()
                .collect(),
        }
    }

    /// Freeze the selection into `privatization_plan_items`.
    ///
    /// Returns the number of item rows written and NO ids: the entity ids go
    /// from this process into a `FORCE`-protected table and come back out only
    /// through [`PrivatizationRepository::load_plan_items_conn`], which requires a
    /// connection migration 087's policy admits.
    ///
    /// # Which connection
    ///
    /// The MAINTENANCE one. 087's INSERT arm is `epigraph_bypass()` alone and
    /// 080 REVOKEs INSERT from `epigraph_app`.
    ///
    /// # The `before_*` columns are read here and not carried from selection
    ///
    /// `before_visibility`, `before_owner_group_id` and `before_had_embedding`
    /// are what a revert restores, so they are read from `claims` in the SAME
    /// statement that writes the item — not from a value the selection pass
    /// captured earlier. A round trip through Rust would widen the window in
    /// which a concurrent write makes the recorded "before" wrong, and a wrong
    /// `before` is an unrevertable privatization.
    ///
    /// The join to `claims` is an INNER one, so an id that no longer names a
    /// live claim is silently absent from the frozen set. That is why the return
    /// value is the ROW COUNT rather than [`Self::item_count`]: the caller
    /// stores what was actually frozen.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn freeze_into(
        &self,
        conn: &mut PgConnection,
        plan_id: Uuid,
    ) -> Result<u64, DbError> {
        if self.items.is_empty() {
            return Ok(0);
        }
        let ids: Vec<Uuid> = self.items.iter().map(|i| i.claim_id).collect();
        let depths: Vec<i32> = self.items.iter().map(|i| i.depth).collect();
        let vias: Vec<String> = self.items.iter().map(|i| i.via.clone()).collect();

        let result = sqlx::query(
            r#"
            INSERT INTO public.privatization_plan_items
                   (plan_id, kind, entity_id, depth, via,
                    before_visibility, before_owner_group_id, before_had_embedding)
            SELECT $1, 'claim', c.id, s.depth, s.via,
                   c.visibility, c.owner_group_id, (c.embedding IS NOT NULL)
              FROM unnest($2::uuid[], $3::int[], $4::text[]) AS s(entity_id, depth, via)
              JOIN public.claims c ON c.id = s.entity_id
            ON CONFLICT (plan_id, kind, entity_id) DO NOTHING
            "#,
        )
        .bind(plan_id)
        .bind(&ids)
        .bind(&depths)
        .bind(&vias)
        .execute(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;

        Ok(result.rows_affected())
    }

    /// The raw selection. **Tests only** — see the type's doc.
    #[must_use]
    pub fn into_selected(self) -> Vec<SelectedClaim> {
        self.items
    }

    /// Build one from an already-computed selection. **Tests only.**
    #[must_use]
    pub fn from_selected(items: Vec<SelectedClaim>) -> Self {
        Self { items }
    }

    /// Private: the id vector the repo primitives take.
    fn ids(&self) -> Vec<Uuid> {
        self.items.iter().map(|i| i.claim_id).collect()
    }

    /// Private: up to `window` ids, drawn round-robin across depth bands.
    fn stratified_window(&self, window: usize) -> Vec<Uuid> {
        if self.items.len() <= window {
            return self.ids();
        }
        let mut bands: BTreeMap<i32, Vec<Uuid>> = BTreeMap::new();
        for item in &self.items {
            bands.entry(item.depth).or_default().push(item.claim_id);
        }
        let mut out = Vec::with_capacity(window);
        let mut round = 0usize;
        while out.len() < window {
            let mut contributed = false;
            for ids in bands.values() {
                if let Some(id) = ids.get(round) {
                    out.push(*id);
                    contributed = true;
                    if out.len() == window {
                        break;
                    }
                }
            }
            if !contributed {
                break;
            }
            round += 1;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structural_edge_types_are_classified_case_insensitively() {
        for name in STRUCTURAL_EDGE_TYPES {
            assert_eq!(classify_edge_type(name), EdgeTypeTier::Structural);
            assert_eq!(
                classify_edge_type(&name.to_ascii_uppercase()),
                EdgeTypeTier::Structural,
                "migration 011 documents both spellings in live data; a tier check \
                 that matched one would let the other through"
            );
        }
    }

    #[test]
    fn restatement_types_default_on_and_everything_else_is_epistemic() {
        assert_eq!(
            classify_edge_type("DERIVED_FROM"),
            EdgeTypeTier::Restatement
        );
        assert_eq!(
            classify_edge_type("decomposes_to"),
            EdgeTypeTier::Restatement
        );
        assert_eq!(classify_edge_type("supports"), EdgeTypeTier::Epistemic);
        assert_eq!(classify_edge_type("contradicts"), EdgeTypeTier::Epistemic);
    }

    #[test]
    fn the_digest_is_a_property_of_the_set_not_of_the_order() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        let forwards = vec![("claim".to_string(), a), ("claim".to_string(), b)];
        let backwards = vec![("claim".to_string(), b), ("claim".to_string(), a)];
        assert_eq!(
            PrivatizationRepository::plan_digest(&forwards),
            PrivatizationRepository::plan_digest(&backwards)
        );
    }

    #[test]
    fn the_digest_separates_kind_from_id() {
        // Without the separator bytes these two distinct sets would collide.
        let id = Uuid::from_u128(1);
        let as_claim = vec![("claim".to_string(), id)];
        let as_evidence = vec![("evidence".to_string(), id)];
        assert_ne!(
            PrivatizationRepository::plan_digest(&as_claim),
            PrivatizationRepository::plan_digest(&as_evidence)
        );
    }

    #[test]
    fn the_digest_changes_when_the_set_changes() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        let one = vec![("claim".to_string(), a)];
        let two = vec![("claim".to_string(), a), ("claim".to_string(), b)];
        assert_ne!(
            PrivatizationRepository::plan_digest(&one),
            PrivatizationRepository::plan_digest(&two),
            "an apply must be refused when the selection has grown underneath it"
        );
    }
}
