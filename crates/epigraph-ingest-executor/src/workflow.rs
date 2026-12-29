//! Workflow ingest executor — applies an [`epigraph_ingest::common::plan::IngestPlan`]
//! built from a [`epigraph_ingest::workflow::WorkflowExtraction`] to the database.
//!
//! This module consolidates logic previously duplicated between
//! `epigraph-mcp::tools::workflow_ingest::do_ingest_workflow_via_pool` and
//! `epigraph-api::routes::workflows::ingest_workflow`.

use std::collections::HashMap;

use uuid::Uuid;

use epigraph_core::TruthValue;
use epigraph_crypto::did_key::author_name_identity;
use epigraph_db::repos::workflow_portability::{PORTABILITY_DIGEST_KEY, PORTABILITY_KEY};
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::{
    AgentRepository, CandidateStateRepository, ClaimRepository, EdgeRepository,
    IngestAuthorRepository, RestoredLink, SecurityEventRepository, WorkflowRepository,
};
use epigraph_ingest::common::plan::{IngestPlan, PlannedClaim};
use epigraph_ingest::workflow::builder::root_workflow_id;
use epigraph_ingest::workflow::WorkflowExtraction;

use crate::error::IngestExecutorError;
use crate::system_agent::get_or_create_system_agent;

/// Labels for one planned claim: always `claim`, plus the plan's `kind` when it
/// is usable as a label.
///
/// `kind` is MACHINE-DERIVED — it is `planned.properties["kind"]`, i.e. whatever
/// the extraction LLM emitted — not a value a caller typed. Since backlog
/// f6310444, `ClaimRepository::create_with_id_if_absent` refuses any label
/// containing `$`. Passing such a `kind` straight through would therefore abort
/// the ENTIRE workflow ingest at the first offending claim (e.g. a plan emitting
/// `kind = "cost_$_per_unit"`), to punish the caller for one cosmetic label on
/// one node.
///
/// So the machine-derived label is DROPPED with a warning rather than escalated
/// into a write error. That keeps the repo-layer guard absolute — no `$` label
/// can reach `claims.labels` from any path — while confining the blast radius of
/// bad LLM output to the label it affects. The `claim` label, which is what the
/// structural queries filter on, always survives.
///
/// One half of the original argument has since dissolved and is recorded rather
/// than deleted: this used to say the abort left "the claims already inserted
/// behind as a partial ingest", because the walk ran on a shared pool with no
/// enclosing transaction. It now runs inside the caller's transaction, so an
/// abort leaves nothing behind. The trade is still worth making — a whole
/// document's ingest lost to one cosmetic label is the wrong price — but it is
/// now "fails cleanly" rather than "fails dirty".
///
/// Note the asymmetry with the caller-supplied paths (`submit_claim`, `memorize`,
/// HTTP `POST /claims`), which REFUSE the write outright: there the caller can
/// see the error and fix the value, and silently dropping their label would be
/// the "silently ungrouped" failure the backlog names. An extraction plan has no
/// such caller — nobody is waiting to correct `properties.kind` — so a hard
/// failure converts a cosmetic defect into data loss for the whole document.
fn labels_for_planned_kind(kind: &str) -> Vec<String> {
    let mut labels = vec!["claim".to_string()];
    let owned = kind.to_string();
    match epigraph_db::reject_unexpanded_labels(std::slice::from_ref(&owned)) {
        Ok(()) => labels.push(owned),
        Err(e) => tracing::warn!(
            kind,
            "workflow ingest: dropping unusable machine-derived kind label: {e}"
        ),
    }
    labels
}

#[cfg(test)]
mod label_derivation_tests {
    use super::labels_for_planned_kind;

    /// The normal case must be untouched: `claim` plus the plan's kind.
    #[test]
    fn a_usable_kind_is_kept_alongside_claim() {
        assert_eq!(
            labels_for_planned_kind("workflow_step"),
            vec!["claim".to_string(), "workflow_step".to_string()]
        );
        // Separators the label vocabulary actually uses must survive — this is
        // the negative direction, guarding against an over-broad predicate.
        assert_eq!(
            labels_for_planned_kind("phase:setup"),
            vec!["claim".to_string(), "phase:setup".to_string()]
        );
    }

    /// An LLM-emitted kind carrying `$` must cost its own label and NOTHING
    /// else. The pre-fix derivation (`vec!["claim", kind]`) handed exactly this
    /// array to `create_with_id_if_absent`, whose guard turns it into
    /// `DbError::InvalidData` — aborting the whole plan walk mid-ingest.
    #[test]
    fn a_kind_carrying_shell_syntax_is_dropped_not_escalated() {
        let kind = "cost_$_per_unit";

        // What the pre-fix code would have written, and what the repo layer
        // does to it. This is the abort mode being closed, asserted rather
        // than described.
        let pre_fix = vec!["claim".to_string(), kind.to_string()];
        assert!(
            epigraph_db::reject_unexpanded_labels(&pre_fix).is_err(),
            "premise of this test: the repo layer refuses the pre-fix array"
        );

        let derived = labels_for_planned_kind(kind);
        assert_eq!(
            derived,
            vec!["claim".to_string()],
            "the offending kind must be dropped, and `claim` must survive"
        );
        assert!(
            epigraph_db::reject_unexpanded_labels(&derived).is_ok(),
            "the derived labels must be writable, i.e. the ingest proceeds"
        );
    }
}

/// The `workflows.metadata` an ingest writes: the caller's `source.metadata`
/// with `source.tags` recorded under `"tags"`, and without a portability
/// marker.
///
/// `"portability"` and `"portability_wfd1"` are dropped, silently, whatever
/// their value (backlog 893cb6d6): the marker is the owning team's, written
/// only by `set_workflow_portability` behind its authority gate, bound to the
/// plan's digest and audited. The digest is computable from the extraction, so
/// a marker taken from the caller could count for a run without any of that.
/// This is the one place every ingest builds the row's metadata (MCP
/// `ingest_workflow`, `store_workflow` and `improve_workflow_hierarchy`, and
/// the REST ingest and store routes), so it is dropped here and not per entry
/// point. A new generation therefore always starts unmarked, even when its
/// extraction carries its parent's stored metadata: the parent's marker was set
/// on the parent's plan.
///
/// `WorkflowSource.tags` is the only place `store_workflow`, `ingest_workflow`
/// and their REST twins put a caller's tags, and nothing else in the ingest
/// reads it, so without this the tags were lost (backlog 055f7114). They are
/// trimmed, empties dropped, and de-duplicated in first-seen order.
///
/// Merge policy, so no other caller value is lost:
/// - no usable tags: the metadata is otherwise returned unchanged (a tagless
///   workflow gets no `"tags"` key);
/// - `Null` metadata (the caller sent none) becomes `{"tags": [...]}`;
/// - an object keeps every other key; a caller `"tags"` ARRAY is extended with the
///   tags it lacks (its own entries first), and a caller `"tags"` that is not
///   an array is left as the caller wrote it;
/// - any other JSON value (a string, number or array) is left unchanged, since
///   it has no key to put the tags under.
///
/// The wfd1 plan digest does not read metadata, so this changes no digest.
fn workflow_row_metadata(metadata: &serde_json::Value, tags: &[String]) -> serde_json::Value {
    let mut metadata = metadata.clone();
    if let Some(obj) = metadata.as_object_mut() {
        obj.remove(PORTABILITY_KEY);
        obj.remove(PORTABILITY_DIGEST_KEY);
    }
    let mut wanted: Vec<String> = Vec::new();
    for t in tags.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
        if !wanted.iter().any(|w| w == t) {
            wanted.push(t.to_string());
        }
    }
    if wanted.is_empty() {
        return metadata;
    }
    let mut obj = match metadata {
        serde_json::Value::Null => serde_json::Map::new(),
        serde_json::Value::Object(o) => o,
        other => return other,
    };
    match obj.get_mut("tags") {
        None => {
            obj.insert("tags".to_string(), serde_json::json!(wanted));
        }
        Some(serde_json::Value::Array(existing)) => {
            for t in wanted {
                if !existing.iter().any(|e| e.as_str() == Some(t.as_str())) {
                    existing.push(serde_json::Value::String(t));
                }
            }
        }
        Some(_) => {}
    }
    serde_json::Value::Object(obj)
}

#[cfg(test)]
mod row_metadata_tests {
    use super::workflow_row_metadata;
    use serde_json::json;

    fn tags(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn tags_are_trimmed_deduplicated_and_empties_dropped() {
        let got = workflow_row_metadata(
            &json!({ "prerequisites": ["cargo"] }),
            &tags(&[" rust ", "", "deployment", "rust", "   "]),
        );
        assert_eq!(
            got,
            json!({ "prerequisites": ["cargo"], "tags": ["rust", "deployment"] })
        );
    }

    #[test]
    fn null_metadata_becomes_an_object_holding_the_tags() {
        assert_eq!(
            workflow_row_metadata(&serde_json::Value::Null, &tags(&["rust"])),
            json!({ "tags": ["rust"] })
        );
    }

    #[test]
    fn no_usable_tags_leaves_the_metadata_untouched() {
        assert_eq!(
            workflow_row_metadata(&serde_json::Value::Null, &tags(&["", "  "])),
            serde_json::Value::Null
        );
        assert_eq!(
            workflow_row_metadata(&json!({ "prerequisites": [] }), &[]),
            json!({ "prerequisites": [] })
        );
    }

    #[test]
    fn a_caller_tags_array_is_extended_not_replaced() {
        let got = workflow_row_metadata(
            &json!({ "owner_team": "infra", "tags": ["legacy", 7] }),
            &tags(&["rust", "legacy"]),
        );
        assert_eq!(
            got,
            json!({ "owner_team": "infra", "tags": ["legacy", 7, "rust"] })
        );
    }

    #[test]
    fn a_supplied_portability_marker_is_dropped_tagged_or_not() {
        for supplied in [
            json!({ "portability": "portable", "portability_wfd1": "wfd1:00", "k": 1 }),
            json!({ "portability": "host:x", "k": 1 }),
            json!({ "portability_wfd1": "wfd1:00", "k": 1 }),
            json!({ "portability": { "nested": true }, "portability_wfd1": null, "k": 1 }),
        ] {
            assert_eq!(
                workflow_row_metadata(&supplied, &[]),
                json!({ "k": 1 }),
                "untagged: {supplied}"
            );
            assert_eq!(
                workflow_row_metadata(&supplied, &tags(&["rust"])),
                json!({ "k": 1, "tags": ["rust"] }),
                "tagged: {supplied}"
            );
        }
    }

    #[test]
    fn values_with_no_place_for_tags_are_left_as_the_caller_wrote_them() {
        assert_eq!(
            workflow_row_metadata(&json!({ "tags": "csv,list" }), &tags(&["rust"])),
            json!({ "tags": "csv,list" })
        );
        assert_eq!(
            workflow_row_metadata(&json!("opaque"), &tags(&["rust"])),
            json!("opaque")
        );
    }
}

/// A newly inserted plan edge as returned by the executor. Callers iterate
/// these post-hoc to fire `auto_wire_edge_if_epistemic` (the executor itself
/// is pure-DB and doesn't depend on epigraph-engine — mirrors the embedding
/// pattern documented in CLAUDE.md "Embedding policy").
#[derive(Debug, Clone)]
pub struct InsertedPlanEdge {
    pub edge_id: Uuid,
    pub source_id: Uuid,
    pub source_type: String,
    pub target_id: Uuid,
    pub target_type: String,
    pub relationship: String,
}

/// Summary of what the executor wrote (or skipped) for a single plan.
#[derive(Debug, Clone)]
pub struct WorkflowIngestExecutionResult {
    pub workflow_id: Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub claims_ingested: usize,
    pub claims_skipped_dedup: usize,
    /// The `executes` edges this call wrote. On an idempotent re-ingest
    /// (`already_ingested`) it is instead the existing plan's `executes` edges
    /// that the CALLER can read, read through the caller's viewer on top of
    /// the stamp's own row security. Zero on a re-ingest
    /// through [`execute_workflow_ingest_plan`], which has no caller viewer.
    pub executes_edges_created: usize,
    /// `true` when this ingest inserted (or upserted) a `workflow → variant_of
    /// → workflow` edge, i.e. when a parent was resolved (the named
    /// `parent_canonical_name` at `generation - 1`, or this lineage's
    /// predecessor; see `WorkflowRepository::resolve_ingest_parent`).
    /// Idempotent re-ingests that hit the gate at step 1 return `false` (no
    /// insertion attempted) even when the edge already exists in the DB.
    pub variant_of_edge_created: bool,
    pub relationship_edges_created: usize,
    /// `true` when the idempotency gate short-circuited (workflow already
    /// has `executes` edges). The other counters are zero in that case, except
    /// `executes_edges_created` (the caller's view of the existing plan).
    pub already_ingested: bool,
    /// (claim_id, content) for every newly inserted claim in this run.
    /// Empty on idempotent re-ingest. Callers embed these to satisfy the
    /// is_current=true → has-embedding invariant; see CLAUDE.md
    /// "Embedding policy".
    pub inserted: Vec<(Uuid, String)>,
    /// (claim_id, content) for every planned claim this run REUSED that a
    /// hierarchical workflow's deprecation had retired, and that this run
    /// revived (current again, its truth value back; backlog 1767f2ae). Its
    /// vectors were nulled at retirement, so callers embed these too: see
    /// [`Self::claims_to_embed`]. Not authored by this call, so not in
    /// [`Self::inserted`].
    pub revived: Vec<(Uuid, String)>,
    /// Newly inserted plan edges (claim→claim relationships from
    /// `IngestPlan::edges`). Callers fire `auto_wire_edge_if_epistemic` on
    /// each so epistemic edges materialize their factor BBA on the target.
    /// Empty on idempotent re-ingest.
    pub inserted_edges: Vec<InsertedPlanEdge>,
    /// Those of [`Self::inserted_edges`] that say what a reviewer rejected, as
    /// far as the caller reads the rejected link. The plan's statement stands
    /// (the rejected row stays rejected), and the answer names it; the same is
    /// on record as `workflows.rejected_link_restated`. Always empty through
    /// [`execute_workflow_ingest_plan`], which has no caller viewer.
    pub restored_links: Vec<RestoredLink>,
    /// The agent every claim this call created is authored by: the CALLER's
    /// own agent for [`execute_workflow_ingest_plan_in_group`], the
    /// workflow-ingest system agent for the caller-less
    /// [`execute_workflow_ingest_plan`]. Callers pass it to
    /// `auto_wire_edge_if_epistemic` as the BBA's `source_agent_id` and stamp
    /// the post-commit embeds from it. `None` on an idempotent re-ingest
    /// (nothing created, no edges to wire).
    pub author_id: Option<Uuid>,
    /// Declared-tenancy ingests only ([`execute_workflow_ingest_plan_in_group`]
    /// with a declaration, or a generation inheriting a group lineage's
    /// group): every planned claim this call did NOT create whose tenancy is
    /// not the declared one, in plan order. On an idempotent re-ingest that is
    /// every planned claim of another tenancy. Always empty otherwise.
    pub reused_items: Vec<ReusedClaim>,
    /// The tenancy of every claim this call CREATED, and of the `workflows`
    /// row when [`Self::row_created`]; `None` on an idempotent re-ingest
    /// (nothing created).
    pub decl: Option<epigraph_core::TenancyDecl>,
    /// Why the plan this call created is private, when nothing was declared
    /// or inherited and the caller's default is not a team
    /// ([`crate::owner::CallerOwner::note`]). `None` otherwise.
    pub visibility_note: Option<String>,
    /// `true` exactly when THIS call's row insert created the `workflows`
    /// row (`WorkflowRepository::insert_root`'s own answer). `false` on a
    /// re-ingest and on a walk admitted under a row that already existed
    /// (one read before the walk, or committed by another caller while the
    /// insert waited). Every effect on the ROW itself (recording a submitter,
    /// storing a goal embedding, announcing `workflow.created`) is keyed on
    /// it, never on a read made before the walk.
    pub row_created: bool,
}

impl WorkflowIngestExecutionResult {
    /// The `(visibility, owner group)` of what this call created, in the
    /// `tenancy` parameter's words (`group` / `public`); `None` when it
    /// created nothing.
    #[must_use]
    pub fn landed(&self) -> Option<(&'static str, Uuid)> {
        self.decl
            .and_then(|d| Some((d.visibility_bind()?, d.owner_group_bind()?)))
    }

    /// Every claim this run left current without a vector: the ones it
    /// [`inserted`](Self::inserted) and the ones it [`revived`](Self::revived).
    /// What a caller embeds post-commit (CLAUDE.md "Embedding policy").
    #[must_use]
    pub fn claims_to_embed(&self) -> Vec<(Uuid, String)> {
        self.inserted.iter().chain(&self.revived).cloned().collect()
    }
}

/// Revive `claim_id` if a hierarchical workflow's deprecation retired it
/// (`ClaimRepository::revive_workflow_deprecation_retired`), for a walk or an
/// `add_step` that reuses the claim. `true` when this call revived it.
///
/// Best-effort and isolated in a SAVEPOINT: the claim may belong to a group
/// the session does not write, where `claims_tenancy`'s `WITH CHECK` refuses
/// the UPDATE (42501). That refusal must not abort the caller's transaction:
/// the claim is then reused as it is, which is what every walk did before.
///
/// `pub` so the savepoint's isolation can be tested on a non-bypassing role
/// (`epigraph-mcp/tests/deprecated_step_revival.rs`); callers outside this
/// crate reach it only through the executor and `add_step`.
///
/// # Errors
/// Only a failure to open, release or roll back the savepoint itself.
pub async fn revive_deprecation_retired(
    conn: &mut sqlx::PgConnection,
    claim_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let mut savepoint = sqlx::Connection::begin(&mut *conn).await?;
    match ClaimRepository::revive_workflow_deprecation_retired(&mut *savepoint, claim_id).await {
        Ok(revived) => {
            savepoint.commit().await?;
            Ok(revived)
        }
        Err(e) => {
            savepoint.rollback().await?;
            tracing::warn!(
                claim_id = %claim_id,
                error = %e,
                "a reused claim a workflow deprecation retired could not be revived on this \
                 session; it is reused as it is (not current, no vector)"
            );
            Ok(false)
        }
    }
}

/// A planned claim a declared-tenancy ingest reused rather than created, whose
/// tenancy differs from the declared one (visibility and owner group). Nothing re-tenants it: the plan then
/// executes a claim outside the declared group, and the caller decides whether
/// that is acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReusedClaim {
    pub claim_id: Uuid,
    /// `public` or `group`; `None` when the caller cannot read a claim that an
    /// `executes` edge it can read names. Only an idempotent re-ingest (which
    /// writes nothing) can report `None`: a fresh walk reuses only claims it
    /// can read.
    pub visibility: Option<String>,
    /// The claim's owner group; `None` exactly when `visibility` is.
    pub owner_group_id: Option<Uuid>,
}

/// The app-side half of a declared-tenancy ingest's authority: the CALLING
/// agent itself must hold a live `writer` / `admin` membership of `group`.
///
/// Asked of the caller's OWN viewer, never its human's: an operated agent's
/// writer authority through its operator (`AgentRepository::require_writer_authority`)
/// would admit every agent the group's writer operates. `viewer` must be the
/// caller's (its principal is compared); a bypass viewer has no writable set
/// and is refused. Call it before any transaction is opened, so a refusal
/// writes nothing. The executor re-asks it LIVE on the write's own
/// transaction ([`crate::owner::caller_writes_group_now`]), so a membership
/// revoked after `viewer` was resolved is refused there.
///
/// # Errors
/// [`IngestExecutorError::CallerNotGroupWriter`].
pub fn require_caller_writes_group(
    viewer: &epigraph_db::visibility::Viewer,
    caller: Uuid,
    group: Uuid,
) -> Result<(), IngestExecutorError> {
    if viewer.principal() == Some(caller) && viewer.writable_groups().contains(&group) {
        Ok(())
    } else {
        Err(IngestExecutorError::CallerNotGroupWriter { caller, group })
    }
}

/// The reused claims among `planned` whose tenancy is not `(visibility,
/// group)`, the declared one, first occurrence first.
async fn reused_with_another_tenancy(
    conn: &mut sqlx::PgConnection,
    planned: impl IntoIterator<Item = Uuid>,
    caller: &epigraph_db::visibility::Viewer,
    (visibility, group): (&str, Uuid),
) -> Result<Vec<ReusedClaim>, IngestExecutorError> {
    let mut ids: Vec<Uuid> = Vec::new();
    for id in planned {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let readable: HashMap<Uuid, (String, Uuid)> =
        ClaimRepository::tenancy_of_conn(conn, caller, &ids)
            .await?
            .into_iter()
            .map(|(id, v, o)| (id, (v, o)))
            .collect();
    Ok(ids
        .into_iter()
        .filter_map(|claim_id| match readable.get(&claim_id) {
            Some((v, o)) if v == visibility && *o == group => None,
            Some((v, o)) => Some(ReusedClaim {
                claim_id,
                visibility: Some(v.clone()),
                owner_group_id: Some(*o),
            }),
            None => Some(ReusedClaim {
                claim_id,
                visibility: None,
                owner_group_id: None,
            }),
        })
        .collect())
}

/// Execute a workflow ingest plan with NO caller: every row is authored by
/// the workflow-ingest SYSTEM agent and owned by its default declaration.
///
/// This is the one remaining system-authored workflow write, for a job with
/// no caller to write as (a fixture, an unattended job). Every request path
/// (MCP and REST) writes as its caller through
/// [`execute_workflow_ingest_plan_in_group`].
///
/// Idempotent. If the canonical workflow already has `executes` edges, this
/// returns early with `already_ingested: true` and no DB writes. Otherwise it
/// inserts the workflow row, ensures author and system agents, persists each
/// planned claim with dedup, writes `workflow —executes→ claim` edges, and
/// emits the intra-claim plan edges.
///
/// # This takes a CONNECTION, and the caller must have stamped it
///
/// Every row below is owned by the author's group (see `decl`), and migration
/// 077's `WITH CHECK` on `claims` and `edges` asks about the ROW's owner
/// group. On the unstamped pool this whole function was refused on a
/// cleanly-migrated schema — `new row violates row-level security policy for
/// table "claims"`, the refusal that made `store_workflow` entirely
/// unavailable. The stamp must be the AUTHOR's: here the system agent's
/// (resolve [`crate::system_agent::system_agent_write_authority`] and pass
/// `&mut *ScopedPool::begin_as(&authority.viewer)`); for
/// [`execute_workflow_ingest_plan_in_group`] the caller's own.
///
/// # And it must be a TRANSACTION, not just a connection
///
/// This walk previously ran statement-by-statement on a shared pool with no
/// enclosing transaction (the note on [`labels_for_planned_kind`] says so in as
/// many words), so a refusal partway through left the `workflows` row, the
/// claims inserted so far and their `executes` edges behind as a partial ingest.
/// Handed `&mut *tx` every statement here is one unit: the ingest either lands
/// or leaves nothing. That is safe to retry precisely because every write is
/// keyed on a DETERMINISTIC id with an `ON CONFLICT` clause — `insert_root` on
/// `(canonical_name, generation)`, `create_with_id_if_absent` on `(id)`,
/// `create_if_not_exists` on the edge triple — so a re-run after a rollback
/// converges rather than accumulating rows.
///
/// # It has no caller viewer
///
/// So an idempotent re-ingest reports `executes_edges_created: 0`: the only
/// count it could read is the stamp's, and the stamp is not the caller. A
/// caller-facing entry point uses [`execute_workflow_ingest_plan_in_group`].
///
/// `key` attests every edge the walk INSERTS (see `execute_plan`); `None`
/// writes them unsigned.
pub async fn execute_workflow_ingest_plan(
    conn: &mut sqlx::PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    plan: &IngestPlan,
    extraction: &WorkflowExtraction,
) -> Result<WorkflowIngestExecutionResult, IngestExecutorError> {
    execute_plan(conn, key, plan, extraction, None, None, None, None).await
}

/// Execute a workflow ingest plan AS THE CALLER: every row the walk creates
/// is authored by `caller.principal()` (`claims.agent_id`), and `conn` must be
/// a transaction stamped from that same caller's viewer.
///
/// `caller` is also the view every tenancy-bearing fact the result reports
/// about rows this call did not write is read through: the existing plan's
/// `executes` count on an idempotent re-ingest, and `reused_items`.
///
/// # Where the rows land (`crate::owner`)
///
/// * `declared: Some(('group', g))` or `Some(('public', g))` (the explicit
///   request to publish): that tenancy for every claim the walk CREATES and
///   the `workflows` row; the `executes` and plan edges derive theirs from
///   their endpoints. Before anything is written (and before the idempotency
///   gate, so a re-ingest is refused the same way) the caller must write `g`
///   NOW, on this transaction ([`crate::owner::caller_writes_group_now`]: the
///   live membership definer and the stamp), else
///   [`IngestExecutorError::CallerNotGroupWriter`].
/// * A NEW generation of a group-PRIVATE lineage inherits its group when it
///   declares none (ruling R-98 Q6(a)); the caller must write it now, else
///   [`IngestExecutorError::InheritedGroupNotWritable`]. Declaring PUBLIC on
///   it is refused ([`IngestExecutorError::DeclaredPublicOverGroupLineage`]):
///   it would publish the lineage.
/// * Otherwise [`crate::owner::resolve_caller_owner`]: a new generation of a
///   PUBLIC lineage stays public, in the lineage's owner group when the caller
///   writes it, else in the caller's own group; a new lineage lands where a
///   claim the caller submits without naming a visibility lands (its default
///   team, else private, with
///   [`WorkflowIngestExecutionResult::visibility_note`]). The parent link is
///   kept whatever the group.
/// * A plan written under a row that already exists (`admitted`, below) and
///   declares nothing takes THAT ROW's tenancy, as an inherited one, so the
///   row, its claims and its edges stay together.
///
/// Claims the walk reuses keep their tenancy; a declared ingest reports those
/// of another tenancy in [`WorkflowIngestExecutionResult::reused_items`]. A
/// reused claim private to a group outside the CALLER's writable set refuses
/// the ingest before any edge is written
/// ([`IngestExecutorError::ReusedClaimOutsideCallerGroups`]).
///
/// # A row this call did not create (`admitted`)
///
/// When the row insert does nothing, a row with the plan's
/// `(canonical_name, generation)` already exists: one the caller's entry
/// point read before the walk, or one ANOTHER caller committed while this
/// insert waited on the unique index (a read made before the walk cannot see
/// that one). Whether the caller created the row is decided by the insert's
/// own answer ([`WorkflowIngestExecutionResult::row_created`]), never by such
/// a read. If the row now shows a plan the walk returns `already_ingested`
/// and writes nothing. Otherwise, unless `admitted` names that row, it stops
/// with [`IngestExecutorError::ExistingWorkflowNeedsAuthority`] before writing
/// anything under it, rolled back to where this call began. The entry point
/// then checks its lineage authority over the row on the same transaction and,
/// if the caller is admitted, calls again with `admitted: Some(row)`. Pass
/// `None` on the first call.
///
/// `key` attests every edge the walk INSERTS (see `execute_plan`): the entry
/// point's own key, never the caller's.
///
/// # A public plan in a group the caller does not write
///
/// The plan's `executes` edges from an existing PUBLIC row (a planless row
/// the walk refills) into public claims are the plan group's (migration 413),
/// so when the caller's row security would refuse an edge in that group they
/// go through migration 414's definer, in one call, with the any-state dedup,
/// which re-checks the caller's live workflow authority and stamps the plan's
/// group (operator ruling 2026-12-06, option 1). `admin` is the audited
/// `claims:admin` act when the caller passes the entry point's admin arm
/// (`None` otherwise); the definer re-checks it, and only for a row no writer
/// arm admits. A
/// refusal there is [`IngestExecutorError::PlanMemberRefused`]. No other edge
/// goes through it: a `variant_of` from such a row stays an ordinary INSERT.
///
/// # A reused claim in a group the caller does not write
///
/// A link out of a public claim is owned by that claim's group (migration
/// 482), so a plan edge whose source is a reused claim of such a group goes
/// through 482's definer: same authority, only the plan's own claims, the
/// source claim's group stamped. A source that is not the plan's own (an
/// operation atom another team owns, named by a cross-reference) is refused
/// with `LNK01`, and the ingest with it.
///
/// # Errors
/// As [`execute_workflow_ingest_plan`], plus
/// [`IngestExecutorError::CallerUnidentified`] for a viewer with no principal,
/// [`IngestExecutorError::CallerNotGroupWriter`],
/// [`IngestExecutorError::InheritedGroupNotWritable`],
/// [`IngestExecutorError::ReusedClaimOutsideCallerGroups`] and
/// [`IngestExecutorError::ExistingWorkflowNeedsAuthority`].
#[allow(clippy::too_many_arguments)]
pub async fn execute_workflow_ingest_plan_in_group(
    conn: &mut sqlx::PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    plan: &IngestPlan,
    extraction: &WorkflowExtraction,
    caller: &epigraph_db::visibility::Viewer,
    declared: Option<epigraph_core::TenancyDecl>,
    admitted: Option<Uuid>,
    admin: Option<epigraph_db::repos::PlanMemberAdminAct>,
) -> Result<WorkflowIngestExecutionResult, IngestExecutorError> {
    // The attempt runs inside a savepoint, so a stop at an existing row the
    // caller has not been admitted over leaves nothing this call wrote (a
    // default group the owner resolution provisioned included) on the
    // transaction the entry point then checks its authority on.
    sqlx::query("SAVEPOINT epigraph_workflow_ingest_attempt")
        .execute(&mut *conn)
        .await?;
    let out = execute_plan(
        conn,
        key,
        plan,
        extraction,
        Some(caller),
        declared,
        admitted,
        admin,
    )
    .await;
    match &out {
        Err(IngestExecutorError::ExistingWorkflowNeedsAuthority { .. }) => {
            sqlx::query("ROLLBACK TO SAVEPOINT epigraph_workflow_ingest_attempt")
                .execute(&mut *conn)
                .await?;
            sqlx::query("RELEASE SAVEPOINT epigraph_workflow_ingest_attempt")
                .execute(&mut *conn)
                .await?;
        }
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT epigraph_workflow_ingest_attempt")
                .execute(&mut *conn)
                .await?;
        }
        // Any other error: the entry point rolls the transaction back (it may
        // be aborted, where a RELEASE would itself fail).
        Err(_) => {}
    }
    out
}

/// What a NEW generation inherits from the lineage it extends: when no row
/// `(canonical_name, generation)` exists yet, the anchors are the lineage's
/// head, then the row the ingest links as its parent
/// (`WorkflowRepository::ingest_anchors`, the anchors the callers' authority
/// check reads, in the same order). Both fields are `None` for a re-ingest or
/// a brand-new lineage. When the walk was `admitted` over an existing row that
/// carries no plan, that row is the one anchor: the claims written under it
/// take its tenancy, not the caller's default, which would split the plan.
/// Read on the plan walk's own (stamped) transaction, under the lineage's row
/// locks: see [`inherited_generation_tenancy`].
#[derive(Debug, Default)]
struct InheritedTenancy {
    /// The group of the first GROUP-visibility anchor (ruling R-98 Q6(a)):
    /// a generation of a group-private lineage stays in that group.
    group: Option<Uuid>,
    /// The owner group of the first PUBLIC anchor: a caller-authored
    /// generation stays there when the caller writes it (`crate::owner`).
    public_owner: Option<Uuid>,
}

/// A caller writes only to a lineage it can read IN FULL (migration 202): on
/// its own stamp a generation private to a group it is not in looks absent, so
/// without this a non-member could mint the next generation of a hidden
/// lineage, or link a hidden parent as none. Asked of the name and of the
/// parent it names.
async fn refuse_lineage_outside_view(
    conn: &mut sqlx::PgConnection,
    extraction: &WorkflowExtraction,
) -> Result<(), IngestExecutorError> {
    for name in std::iter::once(extraction.source.canonical_name.as_str())
        .chain(extraction.source.parent_canonical_name.as_deref())
    {
        if WorkflowRepository::name_has_hidden_rows_conn(&mut *conn, name).await? {
            return Err(IngestExecutorError::LineageOutsideView {
                canonical_name: name.to_string(),
            });
        }
    }
    Ok(())
}

/// The rows a new generation takes its tenancy from, in order; none when the
/// walk extends nothing ([`InheritedTenancy`]).
async fn tenancy_sources(
    conn: &mut sqlx::PgConnection,
    extraction: &WorkflowExtraction,
    admitted: Option<Uuid>,
) -> Result<Vec<Uuid>, IngestExecutorError> {
    let anchors = WorkflowRepository::ingest_anchors(
        &mut *conn,
        &extraction.source.canonical_name,
        extraction.source.generation as i32,
        extraction.source.parent_canonical_name.as_deref(),
    )
    .await?;
    let sources = match anchors.existing {
        None => [anchors.lineage_head, anchors.linked_parent],
        Some(row) if admitted == Some(row) => [Some(row), None],
        Some(_) => [None, None],
    };
    Ok(sources.into_iter().flatten().collect())
}

/// [`InheritedTenancy`] of this ingest, read under the row locks of the
/// lineages it extends.
///
/// The locks are the ones a share of a workflow, its undo and every plan edit
/// take first (`WorkflowRepository::lock_lineages_for_deprecation`; the name's
/// lineage and the parent's in one call, so in one id order). They are held to
/// the end of the transaction: a generation lands in the group its lineage is
/// in when the ingest commits. After the wait the view check
/// (`check_view`: the walk has a caller) and the anchors are asked again,
/// because the lineage may have moved, or grown, meanwhile. A walk that
/// extends nothing takes no lock.
async fn inherited_generation_tenancy(
    conn: &mut sqlx::PgConnection,
    extraction: &WorkflowExtraction,
    admitted: Option<Uuid>,
    check_view: bool,
) -> Result<InheritedTenancy, IngestExecutorError> {
    let mut inherited = InheritedTenancy::default();
    let extended = tenancy_sources(&mut *conn, extraction, admitted).await?;
    if extended.is_empty() {
        return Ok(inherited);
    }
    WorkflowRepository::lock_lineages_for_deprecation(&mut *conn, &extended).await?;
    if check_view {
        refuse_lineage_outside_view(&mut *conn, extraction).await?;
    }
    for anchor in tenancy_sources(&mut *conn, extraction, admitted).await? {
        if let Some((visibility, group)) =
            WorkflowRepository::tenancy_of(&mut *conn, anchor).await?
        {
            if visibility == "group" {
                inherited.group = Some(group);
                return Ok(inherited);
            }
            inherited.public_owner.get_or_insert(group);
        }
    }
    Ok(inherited)
}

/// The workflow ingest's PAYLOAD refusals, which need no database: blank
/// claim content ([`IngestExecutorError::InvalidContent`]), then a claim
/// confidence outside `[0.0, 1.0]`
/// ([`IngestExecutorError::ConfidenceOutOfRange`]), then a content-less
/// generation ([`IngestExecutorError::EmptyGeneration`]), then an edge from a
/// claim to itself ([`IngestExecutorError::RepeatedItem`]), in that order. The
/// walk runs it before any write and before its idempotency gate; an entry
/// point that answers a request WITHOUT the walk (the goal match of
/// `ingest_workflow` on both transports, backlog 1e56802f) runs it first, so a
/// malformed payload is refused there too rather than answered with a match.
///
/// # Errors
/// [`IngestExecutorError::InvalidContent`],
/// [`IngestExecutorError::ConfidenceOutOfRange`],
/// [`IngestExecutorError::EmptyGeneration`] or
/// [`IngestExecutorError::RepeatedItem`].
pub fn refuse_malformed_workflow_plan(
    plan: &IngestPlan,
    extraction: &WorkflowExtraction,
) -> Result<(), IngestExecutorError> {
    let canonical_name = &extraction.source.canonical_name;
    let generation = extraction.source.generation as i32;
    // ── 0. Pre-flight: reject blank claim content before any DB write ────
    // Catches fields that serde(default) silently turns into "" (e.g.
    // Phase.summary when omitted from JSON), which would later hit the
    // claims_content_not_empty DB constraint and leave a zombie workflows row.
    {
        let rev_index: std::collections::HashMap<uuid::Uuid, &str> = plan
            .path_index
            .iter()
            .map(|(path, id)| (*id, path.as_str()))
            .collect();
        for planned in &plan.claims {
            if planned.content.trim().is_empty() {
                let path = rev_index
                    .get(&planned.id)
                    .map(|s| (*s).to_string())
                    .unwrap_or_else(|| planned.id.to_string());
                return Err(crate::error::IngestExecutorError::InvalidContent { path });
            }
        }
        // A caller's confidence outside [0.0, 1.0] (NaN, infinities) is
        // refused here, before any write, rather than clamped in the walk
        // (backlog 41cd11dd). Every transport's workflow ingest reaches this.
        for planned in &plan.claims {
            if let Err(e) = epigraph_core::validate_unit_interval("confidence", planned.confidence)
            {
                let path = rev_index
                    .get(&planned.id)
                    .map(|s| (*s).to_string())
                    .unwrap_or_else(|| planned.id.to_string());
                return Err(crate::error::IngestExecutorError::ConfidenceOutOfRange(
                    epigraph_core::UnitIntervalError {
                        field: format!("{path}.confidence"),
                        ..e
                    },
                ));
            }
        }
    }

    // ── 0b. Pre-flight: refuse a content-less generation (U032) ─────────
    // `WorkflowExtraction::phases` is `#[serde(default)]` and unknown keys are
    // ignored, so a payload whose steps sit under an unrecognised key parses
    // as `phases: []`. As a NEW generation (> 0) that committed the thesis
    // alone, and `improve_workflow_hierarchy` mints `max + 1` on every call,
    // so each agent retry minted another empty generation (backlog 28fb40c4 /
    // 1e6872e7). A plan with no claims at all is refused at every generation:
    // it writes a bare row that the walk's `executes`-edge gate never treats as
    // processed. Generation 0 with a thesis and no steps stays legal: that is
    // the `store_workflow` / `POST /workflows` `steps: []` scaffold `add_step`
    // fills in place. Runs AFTER the blank-content check (callers assert on
    // that error for a blank thesis over a step-less phase) and BEFORE the
    // idempotency gate, so a re-ingest of an empty plan is refused too rather
    // than reported `already_ingested`.
    {
        let level2 = plan.claims.iter().filter(|c| c.level == 2).count();
        if plan.claims.is_empty() || (generation > 0 && level2 == 0) {
            return Err(IngestExecutorError::EmptyGeneration {
                canonical_name: canonical_name.clone(),
                generation,
                level2,
                claims: plan.claims.len(),
            });
        }
    }

    // ── 0c. Pre-flight: refuse an edge from a claim to itself ───────────
    if let Some(edge) = plan
        .edges
        .iter()
        .find(|e| e.source_id == e.target_id && e.source_type == e.target_type)
    {
        return Err(IngestExecutorError::RepeatedItem {
            relationship: edge.relationship.clone(),
            items: paths_of(plan, edge.source_id).join(" and "),
        });
    }
    Ok(())
}

/// The extraction paths that name claim `id`, in document order.
fn paths_of(plan: &IngestPlan, id: Uuid) -> Vec<&str> {
    let mut paths: Vec<&str> = plan
        .path_index
        .iter()
        .filter(|(_, claim)| **claim == id)
        .map(|(path, _)| path.as_str())
        .collect();
    // By the indices in the path, so `steps[2]` comes before `steps[10]`.
    paths.sort_by_key(|path| {
        path.split(|c: char| !c.is_ascii_digit())
            .filter_map(|n| n.parse().ok())
            .collect::<Vec<usize>>()
    });
    paths
}

/// An author of a group plan that names no system identity.
struct GroupAuthor<'a> {
    /// Its index in `source.authors`.
    idx: usize,
    name: &'a str,
    /// The public nodes holding one of the name's keys.
    public: Vec<epigraph_core::Agent>,
}

/// The nodes a group plan's `asserts` edges start from.
#[derive(Default)]
struct GroupAuthorNodes {
    /// By author index: the group's own node.
    own: HashMap<usize, Uuid>,
    /// By author index and claim: the public node the group already credits
    /// with that claim.
    kept: HashMap<(usize, Uuid), Uuid>,
}

/// The nodes of a GROUP plan's authors: the group's own (migration 405), the
/// same node a document ingest into that group finds for the name, created
/// without an `agent.registered` event. A public node, or an event, would show
/// every reader the name.
///
/// The exception is decided claim by claim: a claim the group already credits
/// to a public node of this name keeps that author, and gets no second one for
/// the same entry. That is the state of a workflow ingested before group plans
/// had nodes of their own. The credit exists, so keeping it writes no edge;
/// every other claim of the plan, a public one above all, gets the group's
/// node, whose edges are the group's. An author whose claims are all credited
/// needs no node.
///
/// A name is all there is to go by, so a different person of the same name is
/// still taken for the public node, on the claims already credited to it only.
async fn group_author_nodes(
    conn: &mut sqlx::PgConnection,
    caller: &epigraph_db::visibility::Viewer,
    group: Uuid,
    plan: &IngestPlan,
    authors: &[GroupAuthor<'_>],
) -> Result<GroupAuthorNodes, IngestExecutorError> {
    let claims: Vec<Uuid> = plan.claims.iter().map(|c| c.id).collect();
    let mut nodes = GroupAuthorNodes::default();
    let mut missing: Vec<&GroupAuthor<'_>> = Vec::new();
    for author in authors {
        for public in &author.public {
            let credited =
                claims_crediting(&mut *conn, caller, group, public, author.name, &claims).await?;
            for claim in credited {
                nodes
                    .kept
                    .entry((author.idx, claim))
                    .or_insert_with(|| public.id.into());
            }
        }
        if claims
            .iter()
            .all(|c| nodes.kept.contains_key(&(author.idx, *c)))
        {
            continue;
        }
        match IngestAuthorRepository::group_name_node_conn(&mut *conn, group, author.name).await? {
            Some(id) => {
                nodes.own.insert(author.idx, id);
            }
            None => missing.push(author),
        }
    }
    if missing.is_empty() {
        return Ok(nodes);
    }
    // Every ingest takes this lock before it creates the node, and looks again
    // under it.
    let locks: Vec<String> = missing
        .iter()
        .map(|a| IngestAuthorRepository::name_lock(Some(group), &author_name_identity(a.name)))
        .collect();
    IngestAuthorRepository::lock_identities_conn(&mut *conn, &locks).await?;
    for author in missing {
        let id = match IngestAuthorRepository::group_name_node_conn(&mut *conn, group, author.name)
            .await?
        {
            Some(id) => id,
            None => {
                IngestAuthorRepository::create_group_name_node_conn(&mut *conn, group, author.name)
                    .await?
            }
        };
        nodes.own.insert(author.idx, id);
    }
    Ok(nodes)
}

/// Those of `claims` whose author `public` is by a credit of `group`'s own,
/// when `public` is a node for `name`, by the name it has or was registered
/// under (its key is one key for several names); else none.
///
/// A retracted credit counts, on purpose: a step that evolved closes its
/// edges, and a second node would restate what was retracted. A public claim's
/// credit does not: an operation is one claim for every plan that states it.
async fn claims_crediting(
    conn: &mut sqlx::PgConnection,
    caller: &epigraph_db::visibility::Viewer,
    group: Uuid,
    public: &epigraph_core::Agent,
    name: &str,
    claims: &[Uuid],
) -> Result<Vec<Uuid>, IngestExecutorError> {
    let id = Uuid::from(public.id);
    let credited =
        IngestAuthorRepository::asserted_in_group_conn(&mut *conn, caller, id, claims, group)
            .await?;
    if credited.is_empty() {
        return Ok(credited);
    }
    let identity = author_name_identity(name);
    let is_name =
        |stored: Option<&str>| stored.map(author_name_identity).as_ref() == Some(&identity);
    if is_name(public.display_name.as_deref()) {
        return Ok(credited);
    }
    let registered = IngestAuthorRepository::registered_name_conn(&mut *conn, id).await?;
    Ok(if is_name(registered.as_deref()) {
        credited
    } else {
        Vec::new()
    })
}

/// The walk both entry points share. `caller` is `None` only for
/// [`execute_workflow_ingest_plan`], which never declares a group.
///
/// Every edge the walk writes (`variant_of`, `executes`, the plan edges) is
/// attested at INSERT by `key`: the entry point's own signing
/// key (the MCP server's, the API's), never the caller's. With `None` they are
/// written unsigned; a dedup hit writes nothing onto the existing row.
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
async fn execute_plan(
    conn: &mut sqlx::PgConnection,
    key: Option<EdgeSigningKey<'_>>,
    plan: &IngestPlan,
    extraction: &WorkflowExtraction,
    caller: Option<&epigraph_db::visibility::Viewer>,
    declared: Option<epigraph_core::TenancyDecl>,
    admitted: Option<Uuid>,
    admin: Option<epigraph_db::repos::PlanMemberAdminAct>,
) -> Result<WorkflowIngestExecutionResult, IngestExecutorError> {
    // WHO WRITES: the caller's own agent when there is a caller (every
    // request path), the system agent only for the caller-less entry point.
    let caller_agent = match caller {
        Some(viewer) => Some(
            viewer
                .principal()
                .ok_or(IngestExecutorError::CallerUnidentified)?,
        ),
        None => None,
    };
    // Checked before any anchor is read, and again under the lineage's locks.
    if caller_agent.is_some() {
        refuse_lineage_outside_view(&mut *conn, extraction).await?;
    }
    let inherited =
        inherited_generation_tenancy(&mut *conn, extraction, admitted, caller_agent.is_some())
            .await?;
    // Declaring PUBLIC on a new generation of a group-private lineage would
    // publish the lineage: refused, before anything is written. (Declaring
    // another GROUP the caller writes moves the generation, privately.)
    if let (Some(decl), Some(group)) = (declared, inherited.group) {
        if decl.visibility_bind() == Some("public") {
            return Err(IngestExecutorError::DeclaredPublicOverGroupLineage {
                canonical_name: extraction.source.canonical_name.clone(),
                group,
            });
        }
    }
    // A NEW generation of a group lineage inherits its predecessor's group
    // when it declares none (ruling R-98 Q6(a), backlog 630af617; 074's
    // successor rule). Before, `improve_workflow_hierarchy` or an undeclared
    // next-generation ingest made a PUBLIC row with public claims under a
    // private lineage. The caller must write the inherited group itself NOW,
    // as for a declared one.
    let declared: Option<epigraph_core::TenancyDecl> = match declared {
        Some(decl) => Some(decl),
        None => {
            if let Some(group) = inherited.group {
                let writes = match (caller, caller_agent) {
                    (Some(viewer), Some(agent)) => {
                        viewer.writable_groups().contains(&group)
                            && crate::owner::caller_writes_group_now(&mut *conn, agent, group)
                                .await?
                    }
                    _ => false,
                };
                if !writes {
                    return Err(IngestExecutorError::InheritedGroupNotWritable {
                        caller: caller_agent.unwrap_or_else(Uuid::nil),
                        group,
                    });
                }
            }
            inherited.group.map(epigraph_core::TenancyDecl::group)
        }
    };
    // The declared tenancy as (visibility, owner group). A declaration always
    // names both, and comes with the caller it is declared for.
    let declared_parts: Option<(&'static str, Uuid)> = match declared {
        Some(decl) => match (decl.visibility_bind(), decl.owner_group_bind()) {
            (Some(v), Some(g)) => Some((v, g)),
            _ => {
                return Err(IngestExecutorError::CallerNotGroupWriter {
                    caller: caller_agent.unwrap_or_else(Uuid::nil),
                    group: Uuid::nil(),
                })
            }
        },
        None => None,
    };
    if let (Some((_, group)), None) = (declared_parts, caller) {
        return Err(IngestExecutorError::CallerNotGroupWriter {
            caller: Uuid::nil(),
            group,
        });
    }
    let canonical_name = &extraction.source.canonical_name;
    let generation = extraction.source.generation as i32;
    let goal = &extraction.source.goal;

    let workflow_id = root_workflow_id(extraction);

    // ── 0 / 0b. Pre-flight: the payload's own refusals ──────────────────
    // Blank claim content, then a content-less generation
    // ([`refuse_malformed_workflow_plan`]), before any DB write and before the
    // idempotency gate.
    refuse_malformed_workflow_plan(plan, extraction)?;

    // ── 0c. Declared tenancy: the CALLER must write the group NOW ───────
    // On this transaction: the live membership definer (a membership revoked
    // since the caller's viewer was resolved is refused here, though the stamp
    // still carries it) and the stamp itself (the question every row's
    // `WITH CHECK` asks). Public or group alike: the caller owns what it
    // publishes.
    if let (Some((_, group)), Some(agent)) = (declared_parts, caller_agent) {
        if !crate::owner::caller_writes_group_now(&mut *conn, agent, group).await? {
            return Err(IngestExecutorError::CallerNotGroupWriter {
                caller: agent,
                group,
            });
        }
    }

    // ── 1. Idempotency gate: skip if workflow row already processed ──────
    // The gate DECIDES on the stamp's view (every `executes` edge the stamp
    // can read; for a caller-authored ingest that is the caller's own). A row
    // the stamp cannot read at all is not found here, and its `insert_root`
    // then inserts nothing and is refused (`WorkflowOutsideView`) before any
    // claim is written. It REPORTS the caller's view only; see
    // `executes_edges_created`. Asked again after the row insert when the
    // insert did nothing (step 3): a row another caller committed meanwhile.
    if let Some(existing_id) =
        WorkflowRepository::find_root_by_canonical(&mut *conn, canonical_name, generation).await?
    {
        if let Some(done) =
            already_ingested_result(&mut *conn, extraction, caller, declared_parts, existing_id)
                .await?
        {
            return Ok(done);
        }
    }

    // ── 1b. A generation-0 ingest names no parent (backlog 26a436c6) ────
    // The parent is linked at `generation - 1`
    // (`WorkflowRepository::resolve_ingest_parent`), so at generation 0 a
    // named parent linked nothing and the row was silently stored as a new,
    // parentless lineage that inherited nothing from the workflow it named.
    // Refused instead. After the idempotency gate, so a re-ingest of an
    // existing generation-0 row (which writes nothing either way) keeps its
    // `already_ingested` answer; before any write.
    if generation == 0 {
        if let Some(parent) = extraction
            .source
            .parent_canonical_name
            .as_deref()
            .filter(|p| !p.trim().is_empty())
        {
            return Err(IngestExecutorError::GenerationZeroNamesParent {
                canonical_name: canonical_name.clone(),
                parent_canonical_name: parent.to_string(),
            });
        }
    }

    // ── 2. The author and the tenancy declaration ───────────────────────
    // One decision for the whole plan: every claim this walk creates is
    // authored by the same agent and owned the same way. With a caller, the
    // author is the caller's own agent and the owner is `crate::owner`'s
    // order (a declared or inherited group was proved writable above).
    // Without one, the system agent and its default declaration, as every
    // ingest was before workflow writes moved to the caller.
    //
    // The `workflows` row takes the same declaration (ruling R-74, migration
    // 183): the row is the plan's, and its tenancy is what every reader of
    // the plan and the outcome report decide on.
    let mut visibility_note = None;
    let (author_id, decl) = match caller_agent {
        Some(agent) => {
            let decl = match declared {
                Some(decl) => decl,
                None => {
                    let owner = crate::owner::resolve_caller_owner(
                        &mut *conn,
                        agent,
                        inherited.public_owner,
                    )
                    .await?;
                    visibility_note = owner.note;
                    owner.decl
                }
            };
            (agent, decl)
        }
        None => {
            let system_agent_id = get_or_create_system_agent(&mut *conn).await?;
            let decl = match declared {
                Some(decl) => decl,
                None => {
                    ClaimRepository::default_decl_for_author(&mut *conn, system_agent_id).await?
                }
            };
            (system_agent_id, decl)
        }
    };

    // ── 2b. Ensure author agents ─────────────────────────────────────────
    // Before the claims' locks (2c), as the document walk does: an ingest of
    // one kind that held them while it waited here for an author the other
    // kind was creating would close a cycle.
    let mut author_agent_map: HashMap<usize, Uuid> = HashMap::new();
    // Migration 148: a workflow never names a system identity as its author.
    // The legacy public-constant key is refused before the lookup (never
    // adopted, never re-minted after a rotation); an author that resolves to a
    // REGISTERED system agent under any other key is skipped after it. A
    // skipped author has no `author_agent_map` entry, so its
    // `author_placeholder` plan edges are skipped below.
    let registered_system_agents = if extraction.source.authors.is_empty() {
        Vec::new()
    } else {
        epigraph_db::SystemAgentRepository::registered_agent_ids(&mut *conn)
            .await
            .map_err(|e| {
                IngestExecutorError::AgentCreation(format!("system-agent registry read: {e}"))
            })?
    };
    // A group plan's authors are its group's own nodes, except on a claim the
    // group already credits to the public one; a public plan's are the public
    // nodes ingests made for those names. `decl`, not the caller's
    // declaration: an undeclared new workflow is private too.
    if decl.visibility_bind().is_none() {
        return Err(IngestExecutorError::AgentCreation(
            "the plan's tenancy did not resolve to an owner group".to_string(),
        ));
    }
    let author_group = decl.audience_group();
    let mut group_authors: Vec<GroupAuthor<'_>> = Vec::new();
    let mut new_public_authors: Vec<(usize, &str)> = Vec::new();
    for (idx, author) in extraction.source.authors.iter().enumerate() {
        if author.name.is_empty() {
            continue;
        }
        let (_did, derived_key) = epigraph_crypto::did_key::did_key_for_author(None, &author.name);
        if epigraph_db::is_reserved_author_key(&derived_key) {
            tracing::warn!(
                target: "ingest.authors",
                author_index = idx,
                "skipping an author whose name derives a system agent's legacy key: a document \
                 cannot name a system identity as its author (migration 148)"
            );
            continue;
        }
        let own_key = epigraph_crypto::did_key::group_author_key(None, &author.name);
        let mut holders = Vec::new();
        for key in [own_key, derived_key] {
            holders.extend(
                AgentRepository::get_by_public_key(&mut *conn, &key)
                    .await
                    .map_err(|e| {
                        IngestExecutorError::AgentCreation(format!("author lookup: {e}"))
                    })?,
            );
        }
        if holders
            .iter()
            .any(|h| registered_system_agents.contains(&Uuid::from(h.id)))
        {
            tracing::warn!(
                target: "ingest.authors",
                author_index = idx,
                "skipping an author that resolves to a registered system agent: a document \
                 cannot name a system identity as its author (migration 148)"
            );
            continue;
        }
        if author_group.is_some() {
            group_authors.push(GroupAuthor {
                idx,
                name: &author.name,
                public: holders,
            });
            continue;
        }
        // Holding a name's key makes nobody its author: the node must be one an
        // ingest made for this name.
        match IngestAuthorRepository::public_name_node_conn(&mut *conn, &author.name).await? {
            Some(id) => {
                author_agent_map.insert(idx, id);
            }
            None => new_public_authors.push((idx, &author.name)),
        }
    }
    if !new_public_authors.is_empty() {
        // Every ingest takes this lock before it creates an author's node, all
        // at once and in one order, and looks again under it.
        let locks: Vec<String> = new_public_authors
            .iter()
            .map(|(_, name)| IngestAuthorRepository::name_lock(None, &author_name_identity(name)))
            .collect();
        IngestAuthorRepository::lock_identities_conn(&mut *conn, &locks).await?;
    }
    // Entries of one name get one node, also when its key was not free.
    let mut made: HashMap<String, Uuid> = HashMap::new();
    for (idx, name) in new_public_authors {
        let identity = author_name_identity(name);
        let id = match made.get(&identity) {
            Some(id) => *id,
            None => {
                let id =
                    match IngestAuthorRepository::public_name_node_conn(&mut *conn, name).await? {
                        Some(id) => id,
                        None => {
                            IngestAuthorRepository::create_public_name_node_conn(&mut *conn, name)
                                .await?
                        }
                    };
                made.insert(identity, id);
                id
            }
        };
        author_agent_map.insert(idx, id);
    }
    let mut kept_authors: HashMap<(usize, Uuid), Uuid> = HashMap::new();
    if let Some(group) = author_group {
        // A group plan always has a caller: the caller-less entry point
        // declares public, and a group it would inherit is refused above.
        let caller = caller.ok_or(IngestExecutorError::CallerUnidentified)?;
        let nodes = group_author_nodes(&mut *conn, caller, group, plan, &group_authors).await?;
        author_agent_map.extend(nodes.own);
        kept_authors = nodes.kept;
    }

    // ── 2c. The new claims' dedup locks ─────────────────────────────────
    // All at once, in key order, after the authors and before the workflow row
    // and every claim row (`ClaimRepository::lock_content_hash_agent`,
    // "Deadlocks"), so two walks do not both insert one claim under a fresh id
    // (step 5).
    let new_claims: Vec<(Option<Uuid>, Vec<u8>, Uuid)> = plan
        .claims
        .iter()
        .map(|planned| (Some(planned.id), planned.content_hash.to_vec(), author_id))
        .collect();
    ClaimRepository::lock_new_claims(&mut *conn, &new_claims, decl).await?;

    // ── 3. Insert workflow row (idempotent) ──────────────────────────────
    // The parent is resolved in ONE place, shared with the authority check
    // (`WorkflowRepository::ingest_anchors`): the named parent at
    // `generation - 1`, else this lineage's predecessor (U032). Before, a
    // generation > 0 that named no parent was stored as a parentless root.
    let parent_id = WorkflowRepository::resolve_ingest_parent(
        &mut *conn,
        canonical_name,
        generation,
        extraction.source.parent_canonical_name.as_deref(),
    )
    .await?;

    let row_created = WorkflowRepository::insert_root(
        &mut *conn,
        workflow_id,
        canonical_name,
        generation,
        goal,
        parent_id,
        workflow_row_metadata(&extraction.source.metadata, &extraction.source.tags),
        decl,
    )
    .await
    .map_err(|e| IngestExecutorError::WorkflowInsert(e.to_string()))?;
    if !row_created {
        // The insert did nothing: the row exists. Decided by the insert's own
        // answer, because a read made before it cannot see a row another
        // caller was creating concurrently: this insert waited on that
        // caller's uncommitted row and found it committed.
        //
        // `ON CONFLICT DO NOTHING` also skips a row this stamp cannot read:
        // writing this plan's claims and edges under it would extend a plan
        // the stamp has no view of. Refuse, so nothing is written.
        let Some(existing_id) =
            WorkflowRepository::find_root_by_canonical(&mut *conn, canonical_name, generation)
                .await?
        else {
            return Err(IngestExecutorError::WorkflowOutsideView {
                canonical_name: canonical_name.to_string(),
                generation,
            });
        };
        // The row another caller committed may carry its plan: then this is
        // a re-ingest, and it writes nothing.
        if let Some(done) =
            already_ingested_result(&mut *conn, extraction, caller, declared_parts, existing_id)
                .await?
        {
            return Ok(done);
        }
        // A row with no plan this caller did not create. Attaching the walk
        // to it is a write to an existing workflow: it needs the entry
        // point's lineage authority over that row first, checked on this
        // transaction before anything is written under it. The caller-less
        // fixture path has no caller to check and keeps its old behaviour.
        if caller.is_some() && admitted != Some(existing_id) {
            return Err(IngestExecutorError::ExistingWorkflowNeedsAuthority {
                workflow_id: existing_id,
                canonical_name: canonical_name.to_string(),
                generation,
            });
        }
    }

    // ── 3a. variant_of edge for hierarchical workflows (issue #51) ──────
    // When a parent was resolved above (the named parent, or this lineage's
    // predecessor), insert workflow → variant_of → parent
    // so graph-traversal queries that don't know about workflows.parent_id
    // can still see the lineage. Idempotent on re-ingest via
    // create_if_not_exists.
    let variant_of_edge_created = if let Some(parent_id_uuid) = parent_id {
        EdgeRepository::create_if_absent_including_retracted_signed_conn(
            &mut *conn,
            key,
            workflow_id,
            "workflow",
            parent_id_uuid,
            "workflow",
            "variant_of",
            Some(serde_json::json!({"generation": generation})),
            None,
            None,
        )
        .await?;
        true
    } else {
        false
    };

    // ── 5. Walk planned claims: dedup-by-id ─────────────────────────────
    let mut claims_ingested = 0_usize;
    let mut claims_skipped_dedup = 0_usize;
    let mut inserted: Vec<(Uuid, String)> = Vec::new();
    let mut id_map: HashMap<Uuid, Uuid> = HashMap::new();

    // The tenancy declaration `decl` (step 2) covers every claim this walk
    // creates, as it covered the `workflows` row.
    //
    // `id_map` holds the id each planned claim is STORED under, which is the
    // planned one unless this session cannot read the row that has it
    // (`create_with_id_or_readable_twin_conn`); everything below links the
    // stored id. Its dedup lock is held since step 2c.
    let mut reused_ids: Vec<Uuid> = Vec::new();

    for planned in &plan.claims {
        // A claim the plan names twice is stored once.
        if let Some(stored_id) = id_map.get(&planned.id) {
            claims_skipped_dedup += 1;
            reused_ids.push(*stored_id);
            continue;
        }
        // Range-checked by the pre-flight (step 0); only the 0.01..0.99 band
        // of a computed truth applies here.
        let raw_truth = planned.confidence.clamp(0.01, 0.99);
        let truth = TruthValue::clamped(raw_truth);

        // Derive labels from kind property.
        let kind = planned
            .properties
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("workflow_claim");
        let labels = labels_for_planned_kind(kind);

        let (stored_id, was_new) = ClaimRepository::create_with_id_or_readable_twin_conn(
            &mut *conn,
            planned.id,
            &planned.content,
            &planned.content_hash,
            author_id,
            truth,
            &labels,
            decl,
            key.map(|k| k.attest_claim(&planned.content_hash)),
        )
        .await?;

        if was_new {
            // For level=2 (steps) and level=3 (operations), assign a
            // `step_lineage_id` UUID — see spec
            // `2026-05-05-step-level-versioning-design.md` §6.1, §6.2, §9.6, §9.7.
            // If the caller supplied one in `properties.step_lineage_id`, preserve it;
            // otherwise generate `Uuid::new_v4()`. Level=0/1 (thesis/phase) leave the
            // column NULL — workflow-level `variant_of` covers their evolution (§9.8).
            let mut properties = planned.properties.clone();
            let lineage_uuid: Option<Uuid> = if planned.level == 2 || planned.level == 3 {
                let existing = properties
                    .get("step_lineage_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok());
                let chosen = existing.unwrap_or_else(Uuid::new_v4);
                properties
                    .as_object_mut()
                    .expect("PlannedClaim.properties must be a JSON object")
                    .insert(
                        "step_lineage_id".to_string(),
                        serde_json::Value::String(chosen.to_string()),
                    );
                Some(chosen)
            } else {
                None
            };

            // Set properties + step_lineage_id via raw SQL (no set_properties
            // method on ClaimRepository).
            sqlx::query("UPDATE claims SET properties = $1, step_lineage_id = $2 WHERE id = $3")
                .bind(&properties)
                .bind(lineage_uuid)
                .bind(stored_id)
                .execute(&mut *conn)
                .await?;
            claims_ingested += 1;
            inserted.push((stored_id, planned.content.clone()));
        } else {
            claims_skipped_dedup += 1;
            reused_ids.push(stored_id);
        }

        id_map.insert(planned.id, stored_id);
    }

    // ── 5b. Every reused claim must be the caller's to link ─────────────
    //
    // A reused claim keeps its tenancy, and the edge trigger derives the
    // `executes` / `decomposes_to` edges' owner from their endpoints: an edge to
    // a claim private to G is owned by G. Row security on the caller's stamp
    // refuses an edge into a group the caller does not write; this check
    // refuses it first, by name, before any edge is written, for EVERY
    // caller-authored walk (an undeclared one is group-private too): every
    // reused claim is read on the stamp, and one private to a group outside the
    // caller's own writable set is refused. (Step 5 never reuses a claim the
    // stamp cannot read.) A refusal rolls the whole ingest back.
    // Every planned claim with the id it is stored under, in plan order.
    let stored: Vec<(Uuid, &PlannedClaim)> =
        plan.claims.iter().map(|c| (id_map[&c.id], c)).collect();
    let own_group = decl.owner_group_bind();
    if let Some(caller) = caller {
        let mut ids: Vec<Uuid> = Vec::new();
        for id in &reused_ids {
            if !ids.contains(id) {
                ids.push(*id);
            }
        }
        let on_stamp: HashMap<Uuid, (String, Uuid)> =
            ClaimRepository::tenancy_on_session_conn(&mut *conn, &ids)
                .await?
                .into_iter()
                .map(|(id, v, o)| (id, (v, o)))
                .collect();
        let writable = caller.writable_groups();
        for claim_id in ids {
            let linkable = match on_stamp.get(&claim_id) {
                Some((v, _)) if v == "public" => true,
                Some((_, owner)) => Some(*owner) == own_group || writable.contains(owner),
                None => false,
            };
            if !linkable {
                return Err(IngestExecutorError::ReusedClaimOutsideCallerGroups { claim_id });
            }
        }
    }

    // ── 5c. Revive reused claims a workflow deprecation retired ─────────
    //
    // A claim's id depends only on its text and the `canonical_name`, so a
    // new generation that keeps a deprecated generation's text reuses the
    // retired row. Only a deprecation's MARKED retirement is undone; an
    // `evolve_step` supersede is not (backlog 1767f2ae).
    let mut revived: Vec<(Uuid, String)> = Vec::new();
    for (stored_id, planned) in &stored {
        if reused_ids.contains(stored_id)
            && !revived.iter().any(|(id, _)| id == stored_id)
            && revive_deprecation_retired(&mut *conn, *stored_id).await?
        {
            revived.push((*stored_id, planned.content.clone()));
        }
    }

    // ── 6. workflow —executes→ claim edges ──────────────────────────────
    //
    // `plan_index` IS LOAD-BEARING AND IT IS NEW. Every reader that maps a
    // hierarchical workflow's steps to "plan order" ordered by `e.created_at
    // ASC, c.id ASC`, and that worked only because each edge was inserted on its
    // OWN pool checkout and so got its own `NOW()`. The readers, all now keyed on
    // this ordinal with `created_at` as the fallback:
    //
    // * `WorkflowRepository::resolve_steps_to_heads`, `::resolve_steps_to_heads_batched`
    //   and `::step_texts_for_hierarchical` (`epigraph-db/src/repos/workflow.rs`);
    // * the two `report_hierarchical_outcome` handlers that turn a caller's
    //   `step_index` into a `behavioral_executions.step_claim_id` —
    //   `epigraph-mcp/src/tools/workflow_hierarchical.rs` and
    //   `epigraph-api/src/routes/workflows.rs`;
    // * `workflow_steps::find_phase` and `workflow_steps::ordered_steps`'s
    //   fallback ordering in this crate.
    //
    // The first revision of this comment claimed "every reader" after moving
    // only two of them. The report handlers were among those left behind, and
    // they failed SILENTLY: MEASURED on the real binary as `epigraph_app`, a
    // 6-step workflow reported with step_index 0..5 attached 4 of the 6
    // `behavioral_executions` rows to the WRONG step claim, on both schema
    // configurations, with `isError: false`.
    // `epigraph-mcp/tests/plan_order_under_one_transaction.rs` pins it.
    //
    // `claims.created_at` ties the same way — every claim in the plan is written
    // in this transaction — so a reader choosing among a workflow's claims by
    // `c.created_at` needs this ordinal too, not just the edge readers.
    //
    // Inside one transaction `NOW()` is TRANSACTION-start time in PostgreSQL, so
    // every edge in a plan shares it exactly, the tiebreak falls through to
    // `c.id ASC` — a content-derived UUID — and the steps come back in an
    // arbitrary order. MEASURED, not anticipated:
    // `find_workflow_union_hierarchical_test::find_workflow_returns_a_workflow_that_store_workflow_created`
    // failed with `["record the outcome", "recall recent theme claims", "cluster
    // without wipe_first"]` against a plan that ordered them the other way round.
    //
    // So the ordinal is recorded explicitly instead of being inferred from a
    // timestamp. That is strictly more robust than what it replaces: a
    // `created_at` tiebreak was already fragile for two edges written inside the
    // same clock tick, which is why `c.id ASC` was there at all.
    //
    // A PUBLIC row in a real group the caller's row security would refuse an
    // edge in (an existing row the walk refills: a new row is always in a
    // group the caller writes): its `executes` edges into PUBLIC claims are
    // the plan group's (migration 413), so they go through migration 414's
    // definer, first and in one call (it admits a non-head row only while the
    // row has no plan in force), with the any-state dedup this loop has
    // always used. Every other `executes` edge is the ordinary INSERT below.
    let mut definer_members: Vec<(Uuid, serde_json::Value)> = Vec::new();
    if let Some(viewer) = caller {
        let plan_owner = match WorkflowRepository::tenancy_of(&mut *conn, workflow_id).await? {
            Some((visibility, owner))
                if visibility == "public"
                    && !owner.is_nil()
                    && owner != Uuid::from_u128(0xdead) =>
            {
                Some(owner)
            }
            _ => None,
        };
        if let Some(owner) = plan_owner {
            if !epigraph_db::GroupMembershipRepository::session_admits_group_write_conn(
                &mut *conn, owner,
            )
            .await?
            {
                let ids: Vec<Uuid> = stored.iter().map(|(id, _)| *id).collect();
                let public: std::collections::HashSet<Uuid> =
                    ClaimRepository::tenancy_of_conn(&mut *conn, viewer, &ids)
                        .await?
                        .into_iter()
                        .filter(|(_, v, _)| v == "public")
                        .map(|(id, _, _)| id)
                        .collect();
                for (plan_index, (stored_id, planned)) in stored.iter().enumerate() {
                    // A claim the plan names twice is one membership (the
                    // ordinary loop's dedup keeps the first index too).
                    if public.contains(stored_id)
                        && !definer_members.iter().any(|(id, _)| id == stored_id)
                    {
                        definer_members.push((
                            *stored_id,
                            serde_json::json!({
                                "level": planned.level,
                                "plan_index": plan_index,
                            }),
                        ));
                    }
                }
            }
        }
    }
    if !definer_members.is_empty() {
        EdgeRepository::create_plan_members_by_definer_signed_conn(
            &mut *conn,
            key,
            workflow_id,
            &definer_members,
            admin,
            true,
        )
        .await
        .map_err(|e| {
            if crate::workflow_steps::is_plan_authority_refusal(&e) {
                IngestExecutorError::PlanMemberRefused {
                    canonical_name: canonical_name.to_string(),
                    generation,
                    caller: author_id,
                }
            } else {
                IngestExecutorError::Repository(e)
            }
        })?;
    }
    let mut executes_edges = definer_members.len();
    for (plan_index, (stored_id, planned)) in stored.iter().enumerate() {
        if definer_members.iter().any(|(id, _)| id == stored_id) {
            continue;
        }
        let (_row, _was_created) =
            EdgeRepository::create_if_absent_including_retracted_signed_conn(
                &mut *conn,
                key,
                workflow_id,
                "workflow",
                *stored_id,
                "claim",
                "executes",
                Some(serde_json::json!({
                    "level": planned.level,
                    "plan_index": plan_index,
                })),
                None,
                None,
            )
            .await?;
        executes_edges += 1;
    }

    // ── 7. Intra-claim plan edges (decomposes_to / step_follows / phase_follows / cross-refs) ──
    let mut relationships_created = 0_usize;
    let mut inserted_edges: Vec<InsertedPlanEdge> = Vec::new();
    // A plan claim reused from another group (an earlier generation's step, say)
    // is a link source this session does not write for: its links go through
    // migration 482's definer: the plan's order and nesting on the caller's
    // workflow authority, any other link on the source's group's (523).
    let link_sources: Vec<Uuid> = plan.claims.iter().map(|c| c.id).collect();
    let foreign_sources =
        EdgeRepository::link_sources_not_written(&mut *conn, &link_sources).await?;
    for edge in &plan.edges {
        let (src, src_type) = if edge.source_type == "author_placeholder" {
            let idx = edge.properties["author_index"].as_u64().unwrap_or(0) as usize;
            let Some(&agent_uuid) = kept_authors
                .get(&(idx, edge.target_id))
                .or_else(|| author_agent_map.get(&idx))
            else {
                continue;
            };
            (agent_uuid, "agent".to_string())
        } else {
            let mapped = id_map
                .get(&edge.source_id)
                .copied()
                .unwrap_or(edge.source_id);
            (mapped, edge.source_type.clone())
        };
        let tgt = id_map
            .get(&edge.target_id)
            .copied()
            .unwrap_or(edge.target_id);

        let (row, was_created) =
            if src_type == "claim" && edge.target_type == "claim" && foreign_sources.contains(&src)
            {
                EdgeRepository::create_plan_claim_link_signed_conn(
                    &mut *conn,
                    key,
                    workflow_id,
                    src,
                    tgt,
                    &edge.relationship,
                    edge.properties.clone(),
                    admin,
                    true,
                )
                .await
                .map_err(|e| {
                    if crate::workflow_steps::is_plan_authority_refusal(&e) {
                        IngestExecutorError::PlanMemberRefused {
                            canonical_name: canonical_name.to_string(),
                            generation,
                            caller: author_id,
                        }
                    } else {
                        IngestExecutorError::Repository(e)
                    }
                })?
            } else {
                EdgeRepository::create_if_absent_including_retracted_signed_conn(
                    &mut *conn,
                    key,
                    src,
                    &src_type,
                    tgt,
                    &edge.target_type,
                    &edge.relationship,
                    Some(edge.properties.clone()),
                    None,
                    None,
                )
                .await?
            };
        relationships_created += 1;
        if was_created {
            inserted_edges.push(InsertedPlanEdge {
                edge_id: row.id,
                source_id: src,
                source_type: src_type,
                target_id: tgt,
                target_type: edge.target_type.clone(),
                relationship: edge.relationship.clone(),
            });
        }
    }

    // A plan may state a link a reviewer rejected, and then says so: in the
    // answer and on record.
    let restored_links = match caller {
        Some(caller) => {
            let written: Vec<Uuid> = inserted_edges.iter().map(|e| e.edge_id).collect();
            CandidateStateRepository::rejected_beside(&mut *conn, caller, &written).await?
        }
        None => Vec::new(),
    };
    if !restored_links.is_empty() {
        SecurityEventRepository::rejected_link_restated(&mut *conn, workflow_id, &restored_links)
            .await?;
    }

    let reused_items = match (declared_parts, caller) {
        (Some(parts), Some(caller)) => {
            reused_with_another_tenancy(&mut *conn, reused_ids, caller, parts).await?
        }
        _ => Vec::new(),
    };

    Ok(WorkflowIngestExecutionResult {
        workflow_id,
        canonical_name: canonical_name.clone(),
        generation,
        claims_ingested,
        claims_skipped_dedup,
        executes_edges_created: executes_edges,
        variant_of_edge_created,
        relationship_edges_created: relationships_created,
        already_ingested: false,
        inserted,
        revived,
        inserted_edges,
        restored_links,
        author_id: Some(author_id),
        reused_items,
        decl: Some(decl),
        visibility_note,
        row_created,
    })
}

/// The idempotent re-ingest answer over `existing_id`, if that row already
/// carries a plan the stamp can read (any `executes` edge): nothing is
/// written, and the result reports the caller's view of the existing plan.
/// `None` when the row shows no plan, so the walk is not a re-ingest.
async fn already_ingested_result(
    conn: &mut sqlx::PgConnection,
    extraction: &WorkflowExtraction,
    caller: Option<&epigraph_db::visibility::Viewer>,
    declared_parts: Option<(&'static str, Uuid)>,
    existing_id: Uuid,
) -> Result<Option<WorkflowIngestExecutionResult>, IngestExecutorError> {
    // Plan order, which `reused_items` answers in. The edges of one ingest share
    // one `created_at`, so the time only orders edges without the ordinal.
    let targets: Vec<Uuid> = sqlx::query_scalar(
        "SELECT target_id FROM edges \
         WHERE source_id = $1 AND source_type = 'workflow' AND relationship = 'executes' \
         ORDER BY CASE WHEN properties->>'plan_index' ~ '^[0-9]{1,9}$' \
                       THEN (properties->>'plan_index')::int ELSE 2147483647 END, \
                  created_at, id",
    )
    .bind(existing_id)
    .fetch_all(&mut *conn)
    .await?;
    if targets.is_empty() {
        return Ok(None);
    }
    let visible_to_caller = match caller {
        Some(caller) => {
            let mut ids: Vec<Uuid> = Vec::new();
            for id in &targets {
                if !ids.contains(id) {
                    ids.push(*id);
                }
            }
            let readable: std::collections::HashSet<Uuid> =
                ClaimRepository::tenancy_of_conn(&mut *conn, caller, &ids)
                    .await?
                    .into_iter()
                    .map(|(id, _, _)| id)
                    .collect();
            targets.iter().filter(|t| readable.contains(t)).count()
        }
        None => 0,
    };
    let reused_items = match (declared_parts, caller) {
        (Some(parts), Some(caller)) => {
            reused_with_another_tenancy(&mut *conn, targets.iter().copied(), caller, parts).await?
        }
        _ => Vec::new(),
    };
    Ok(Some(WorkflowIngestExecutionResult {
        workflow_id: existing_id,
        canonical_name: extraction.source.canonical_name.clone(),
        generation: extraction.source.generation as i32,
        claims_ingested: 0,
        claims_skipped_dedup: 0,
        executes_edges_created: visible_to_caller,
        variant_of_edge_created: false,
        relationship_edges_created: 0,
        already_ingested: true,
        inserted: Vec::new(),
        revived: Vec::new(),
        inserted_edges: Vec::new(),
        restored_links: Vec::new(),
        author_id: None,
        reused_items,
        decl: None,
        visibility_note: None,
        row_created: false,
    }))
}
