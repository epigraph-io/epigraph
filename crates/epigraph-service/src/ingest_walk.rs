//! The document walk (backlog 15f37caf): the one walker behind the MCP tools
//! `ingest_document`, `ingest_document_inline` and `ingest_document_spine`
//! and the operator `ingest-document` CLI, with the checks every entry point
//! makes before it. It moved here from the MCP crate's `tools::ingestion`,
//! which keeps thin wrappers that answer its responses as tool results, so
//! a front end runs an ingest on a [`Ctx`] with no MCP server object.
//!
//! Declared by `ingest.rs` (`super`), which re-exports its public items.

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use epigraph_core::{
    AgentId, Claim, ClaimId, Evidence, EvidenceType, Methodology, ReasoningTrace, TraceInput,
    TruthValue,
};
use epigraph_crypto::ContentHasher;
use epigraph_db::{
    ClaimRepository, EdgeRepository, EvidenceRepository, PaperRepository, ReasoningTraceRepository,
};
use epigraph_ingest::common::licence::{passage_retention_permitted, withheld_passage_body};
use epigraph_ingest::common::plan::{IngestPlan, PlannedClaim};
use epigraph_ingest::document::builder::{
    adopt_recorded_ids, build_ingest_plan, build_ingest_plan_keyed, build_ingest_plan_scoped,
};
use epigraph_ingest::document::schema::{DocumentExtraction, DocumentSource};
use serde::Serialize;

use super::{
    other_scope_copies_on, other_scope_copy_warning, refuse_other_scope_copy, DocumentCopy,
    PIPELINE_VERSION_BASE,
};
use crate::claims::EmbeddingSource;
use crate::ctx::{Ctx, ServiceHost};
use crate::ds_auto::{self, BatchDsEntry};
use crate::errors::{db_caller_error, internal_error, invalid_params, ServiceError};

/// What a document walk needs from its host beyond the [`Ctx`] it runs in: the
/// host's embedder, for the claims the walk created (backlog 15f37caf). The
/// MCP server implements it over its own embedder; a host with no provider
/// answers `true` from [`Self::embeddings_disabled`] and the walk queues no
/// embedding.
///
/// `Clone + 'static`: the post-commit embedding loop is detached
/// ([`crate::background`]) and owns a clone of the host.
pub trait IngestHost: ServiceHost + EmbeddingSource + Clone + Send + Sync + 'static {
    /// True when this host has no embedding provider, so every provider call
    /// would fail.
    fn embeddings_disabled(&self) -> bool;

    /// Embed `text` and store the vector on `claim_id` through the host's own
    /// store path: the walk's path for a host on a DECLARED privileged pool
    /// ([`Ctx::on_a_privileged_pool`]), which has no `ScopedPool` to stamp.
    /// `true` when the vector was stored.
    fn embed_and_store(
        &self,
        claim_id: Uuid,
        text: &str,
    ) -> impl std::future::Future<Output = bool> + Send;
}

/// Pipeline version stamp written on the paper's `processed_by` edge and read
/// by `check_already_ingested`.
///
/// For documents ingested whole (papers), this is just `PIPELINE_VERSION_BASE`.
/// For chunked ingests where many `DocumentExtraction`s share one paper row
/// (e.g. a textbook ingested chapter-by-chapter), `source.metadata.chapter_index`
/// is appended (`...:ch{n}`), and
/// `EdgeRepository::create_processed_by_stamp_if_absent_conn` keys its dedup on
/// the stamp, so each chunk records its own `processed_by` edge and
/// `check_already_ingested` can answer for one chunk. The ingest tools do not
/// short-circuit on the stamp: node-level dedup makes a re-run safe.
fn effective_pipeline_version(extraction: &DocumentExtraction) -> String {
    extraction
        .source
        .metadata
        .get("chapter_index")
        .and_then(serde_json::Value::as_u64)
        .map_or_else(
            || PIPELINE_VERSION_BASE.to_string(),
            |n| format!("{PIPELINE_VERSION_BASE}:ch{n}"),
        )
}

/// Synchronous write-authority preflight for the two DETACHED ingest entry
/// points, run before anything is written. It also returns the document's
/// `papers` row as the walk will leave it ([`PaperRepository::planned`]), read
/// on the same stamped transaction, so the queued answer can name the paper's
/// id and stored title before the walk that writes the row has run.
///
/// `do_ingest_document` runs in a spawned task, so a refusal inside it
/// reaches no caller — the caller has already been told `queued`. The walk is
/// now one author-stamped transaction, so such a refusal leaves nothing behind
/// (and no `processed_by` edge, which is what `check_already_ingested` reports),
/// but the COMMON refusals are knowable before the task starts: the author
/// cannot write the group that owns every row the walk writes (its own
/// personal group, or its operator's when it is operator-linked and acting;
/// see `owner_decl`), the author is bound to no human operator once operator
/// binding is armed (`OPL01`), a linked agent whose link is not acting would
/// fall back to a group its operator does not write (`OPL02`), or the process
/// was built without a `ScopedPool`. This opens exactly the transaction the task will open, from the same
/// author, runs the same owner-group check ([`IngestTx::owner_decl`]), and
/// drops it: so that refusal is returned to the caller as an error with nothing
/// written, instead of a `queued` over a task that cannot write.
///
/// Checking only "some writable group" was the earlier shape, and it was the
/// wrong question: a server agent revoked in its personal group but live in a
/// team group passed it, and the detached walk then revived the revoked
/// membership (see `owner_decl`).
///
/// What it cannot pre-empt, and is disclosed rather than hidden: a failure
/// specific to the document's content (a constraint on one of its rows, a
/// converged atom owned by another group). Those still surface only in the
/// server log and as the ABSENCE of the paper's `processed_by` edge.
///
/// It also returns the document's readable rows in OTHER scopes
/// ([`other_scope_copies_on`], backlog 1b1e16a5) for the queued answer's
/// warning, and with `strict` (`refuse_other_scope_copy`) refuses an ingest
/// that would create its scope's row beside one.
// Eight arguments: each is one input of the preflight the walk repeats.
#[allow(clippy::too_many_arguments)]
pub async fn preflight_write_authority(
    server: &Ctx,
    viewer: &epigraph_db::visibility::Viewer,
    tool_name: &'static str,
    auth: Option<&epigraph_auth::AuthContext>,
    source: &epigraph_ingest::document::schema::DocumentSource,
    doi: &str,
    choice: epigraph_core::VisibilityChoice,
    strict: bool,
) -> Result<(epigraph_db::repos::paper::PlannedPaper, Vec<DocumentCopy>), ServiceError> {
    let author = server.write_identity(auth, viewer).await?;
    let agent_id = author.agent_id();
    // The visibility too: a refused team is reported here, not after `queued`.
    let resolution = resolve_ingest_visibility(server, agent_id, choice).await?;
    let mut tx = begin_ingest_tx(server, author, tool_name, resolution.grant()).await?;
    // The OWNER group, not merely "some writable group": the same read-only
    // check the walk itself makes (`IngestTx::owner_decl`), so an author whose
    // owner-group membership is revoked or read-only, an unbound author once
    // armed (OPL01), and a linked agent whose link is not acting (OPL02) are
    // refused HERE, to the caller, instead of being told `queued` over a task
    // that writes nothing.
    let decl = tx.owner_decl(agent_id, tool_name, &resolution).await?;
    // Every explicit `source.authors[].agent_id` names an agent that may
    // author (backlog 94cc12db), on the same connection the walk will use, so
    // an unknown or system id is refused to the caller, not in the detached
    // task's log. On a re-ingest (the row
    // exists) the name-derived authors an `agent_id` replaces are retracted
    // here too, inside this transaction, so an author this caller cannot
    // retract is refused now rather than in the task.
    // The row THIS ingest would write into: the document's row in the scope
    // the ingest declares (migration 246), read on the same stamped
    // transaction. Another scope's row of the same document is not this
    // ingest's paper, and another group's private one is not visible here.
    // When that scope has none, the id the walk is to insert it under: the
    // document-derived id for a public row, a random one for a group's copy.
    let paper = PaperRepository::planned(&mut *tx, doi, Some(&source.title), decl)
        .await
        .map_err(internal_error)?;
    // The document's OTHER readable rows, as the caller reads them.
    let copies =
        other_scope_copies_on(&mut tx, viewer, doi, paper.exists.then_some(paper.id)).await?;
    if strict {
        refuse_other_scope_copy(doi, &copies, !paper.exists)?;
    }
    super::authors::preflight_document_authors(
        &mut tx,
        viewer,
        super::authors::author_scope(decl)?,
        &source.authors,
        agent_id,
        paper.exists.then_some(paper.id),
    )
    .await?;
    // Nothing is kept from it; dropping it rolls back (the retractions too).
    drop(tx);
    Ok((paper, copies))
}

/// Refuse a document whose `relationships` name `supersedes` in any spelling
/// (supersede SPEC K12a): the lineage edge is the supersession act's alone.
/// A caller payload error, before any write, on every document entry point.
pub fn refuse_lineage_relationships(extraction: &DocumentExtraction) -> Result<(), ServiceError> {
    epigraph_ingest::common::schema::refuse_lineage_relationships(&extraction.relationships)
        .map_err(invalid_params)
}

/// Refuse a document whose `relationships` name `CORROBORATED` in any
/// spelling (ownership spec P4): the re-assertion record is the re-assertion
/// acts' alone. A caller payload error, before any write, on every document
/// entry point.
pub fn refuse_corroborated_relationships(
    extraction: &DocumentExtraction,
) -> Result<(), ServiceError> {
    epigraph_ingest::common::schema::refuse_corroborated_relationships(&extraction.relationships)
        .map_err(invalid_params)
}

/// Refuse a document whose `relationships` name a relation the registry
/// enforces between other types than claim and claim (backlog 0bd0d926), which
/// the edge writer would refuse inside the walk. A caller payload error, before
/// any write, on every document entry point.
pub fn refuse_wrong_typed_relationships(
    extraction: &DocumentExtraction,
) -> Result<(), ServiceError> {
    epigraph_ingest::common::schema::refuse_wrong_typed_relationships(&extraction.relationships)
        .map_err(invalid_params)
}

/// Refuse a document whose `relationships` name a path that resolves to no
/// node of it (a section, paragraph or atom index past the last one): the
/// plan builder would skip that relationship and the caller would never learn
/// its edge was not written (backlog cb063a98). A caller payload error,
/// before any write, on every document entry point; the message names every
/// such path as the caller wrote it.
///
/// `levels`: a spine walk writes no atom and no edge touching one, and a
/// spine payload usually carries no atoms, so an unresolved ATOM path is not
/// refused there (the full ingest that follows refuses it).
pub fn refuse_unresolved_relationship_paths(
    extraction: &DocumentExtraction,
    levels: IngestLevels,
) -> Result<(), ServiceError> {
    let unresolved: Vec<_> =
        epigraph_ingest::document::builder::unresolved_relationship_paths(extraction)
            .into_iter()
            .filter(|u| levels.includes(3) || !u.normalized.contains(".atoms["))
            .collect();
    epigraph_ingest::common::paths::refuse_unresolved_relationship_paths(&unresolved)
        .map_err(invalid_params)
}

/// Refuse a document whose `source.authors[].agent_id` or `.orcid` is
/// malformed, on a placeholder name, or repeated (backlog 94cc12db), or whose
/// entry gives both: a caller payload error, before any write, on every document entry point. Whether each id names an
/// agent that may author is checked on a connection: in the handlers'
/// preflight and again in the walk (`tools::ingest_authors`).
pub fn refuse_bad_author_ids(extraction: &DocumentExtraction) -> Result<(), ServiceError> {
    let authors = &extraction.source.authors;
    super::authors::parse_explicit_author_ids(authors)?;
    super::authors::parse_author_orcids(authors)?;
    Ok(())
}

/// Refuse a paragraph `confidence` outside `[0.0, 1.0]` (NaN and infinities
/// included), naming its path: a caller payload error, before any write, on
/// every document entry point. It used to be clamped in the walk, so a `1.5`
/// was stored as `1.0` without a word (backlog 41cd11dd).
pub fn refuse_out_of_range_confidences(
    extraction: &DocumentExtraction,
) -> Result<(), ServiceError> {
    for (si, section) in extraction.sections.iter().enumerate() {
        for (pi, paragraph) in section.paragraphs.iter().enumerate() {
            crate::errors::unit_interval(
                &format!("sections[{si}].paragraphs[{pi}].confidence"),
                paragraph.confidence,
            )?;
        }
    }
    Ok(())
}

/// The refusal for a `workflow_id` the ingesting agent may not read: the same
/// words for an unknown id and for another group's workflow, so the answer is
/// no existence oracle.
pub fn unreadable_workflow(workflow_id: Uuid) -> ServiceError {
    invalid_params(format!(
        "workflow_id {workflow_id} names no workflow you can read (a `workflows` row id, as \
         ingest_workflow or get_workflow_plan name it); nothing was written"
    ))
}

/// The `raw_content` of the evidence row a document ingest writes for one
/// planned claim. Always the citation, the passage's locator and the BLAKE3
/// hash of the passage; the passage text itself only when the source's
/// licence permits retention ([`passage_retention_permitted`]).
///
/// When the locator carries a byte span (a Tier-1 extraction, or a passage
/// the planner found verbatim in `source_text`), a reader who holds the source
/// re-derives the quote from it and checks it against the hash. Otherwise the
/// locator ends in `source_verifiable: false` (a Tier-2 extraction with no
/// `source_text`, or a passage that does not occur in it), and the hash pins
/// what was extracted, not a reproducible span (backlog c083c1c9; see
/// `epigraph_ingest::document::builder::passage_locator`).
///
/// This removes the passage from the evidence row only. A level-2 paragraph
/// claim's own `content` stays the paragraph text, verbatim (see
/// `epigraph_ingest::document::builder::build_ingest_plan`; Tier-1 extraction
/// is verbatim by design), and stays team-scoped: migration 365 refuses
/// (`LIC05`) every write that would make such a claim public while the paper
/// whose ingest created it has no licence that permits retention, a
/// public-visibility ingest of that paper included.
///
/// The evidence row's `content_hash` is the hash of THIS string, so two
/// different passages on one claim still produce two different rows.
#[must_use]
pub fn literature_evidence_body(
    paper_title: &str,
    doi: &str,
    planned: &PlannedClaim,
    licence: Option<&str>,
) -> String {
    let passage = planned
        .supporting_text
        .as_deref()
        .unwrap_or(&planned.content);
    let passage_hash = ContentHasher::to_hex(&ContentHasher::hash(passage.as_bytes()));
    let locator = planned
        .supporting_locator
        .clone()
        .unwrap_or_else(|| format!("level_{}", planned.level));
    match licence {
        Some(licence) if passage_retention_permitted(Some(licence)) => format!(
            "Source: {paper_title} (DOI: {doi}). Locator: {locator}. Passage BLAKE3: \
             {passage_hash}. Licence: {licence}. Passage: '{passage}'"
        ),
        _ => withheld_passage_body(paper_title, doi, &locator, &passage_hash, licence),
    }
}

/// Resolve an ingest's visibility for its author: whose the claims are, and
/// the team-write grant to stamp (D-V3). Pure definer reads on the pool. The
/// home group stays `IngestTx::owner_decl`'s read-only resolution.
async fn resolve_ingest_visibility(
    server: &Ctx,
    agent_id: Uuid,
    choice: epigraph_core::VisibilityChoice,
) -> Result<epigraph_db::ChoiceResolution, ServiceError> {
    let mut conn = server.pool.acquire().await.map_err(internal_error)?;
    ClaimRepository::resolve_visibility_choice(&mut conn, agent_id, choice)
        .await
        .map_err(ServiceError::Repository)
}

/// Core ingestion logic factored out so integration tests can drive a parsed
/// `DocumentExtraction` without round-tripping through the file-path validation
/// in `ingest_document`.
#[allow(clippy::too_many_lines)]
/// Add this document's labels (`doi:<doi>` and the caller's `labels`, see
/// [`ingest_claim_labels`]) to a claim the walk RESOLVED TO rather than
/// created — returning `false`, with nothing changed, when that claim belongs
/// to a group the ingesting agent cannot write.
///
/// # Why a refusal here is skipped rather than propagated
///
/// Atoms are content-addressed: convergence onto a row another agent already
/// wrote is how cross-source corroboration finds agreement, and it is the
/// FEATURE. On the stamped transaction, adding a label to such a row is an
/// `UPDATE claims` that `claims_tenancy`'s `WITH CHECK` refuses (the row's
/// owner is not in the author's writable set). Propagating that would abort the
/// WHOLE document for one converged atom. MEASURED on a cleanly-migrated schema
/// as `epigraph_app`: a document whose first atom converged onto a workflow
/// operation atom owned by the ingest-system group wrote nothing at all
/// (`processed_by=0 doc_claims=0`). The tenancy-correct outcome is narrower:
/// this author may not tag another group's claim, so the tag is not applied,
/// and the paper still `asserts` the atom (that edge is written by the caller).
///
/// # Why a SAVEPOINT (hard constraint #6)
///
/// This is a swallowed failure inside the caller's transaction. Without its own
/// savepoint the refused statement would abort the whole transaction, and the
/// eventual COMMIT would be answered with ROLLBACK and no error — the ingest
/// reporting success having written nothing. Only an RLS refusal (SQLSTATE
/// 42501) and the `claim_sealed` refusal of a sealed claim are swallowed; every
/// other error propagates and fails the document.
async fn label_resolved_claim(
    conn: &mut sqlx::PgConnection,
    claim_id: Uuid,
    labels: &[String],
) -> Result<bool, ServiceError> {
    use sqlx::Acquire;
    let mut sp = conn.begin().await.map_err(internal_error)?;
    match ClaimRepository::update_labels_conn(&mut sp, claim_id, labels, &[]).await {
        Ok(_) => {
            sp.commit().await.map_err(internal_error)?;
            Ok(true)
        }
        Err(e) if is_rls_refusal(&e) => {
            sp.rollback().await.map_err(internal_error)?;
            tracing::warn!(
                target: "tenancy.scoped_write",
                claim_id = %claim_id,
                labels = labels.len(),
                "ingest resolved to an existing claim owned by a group this agent cannot write; \
                 its document labels were NOT added (the paper still asserts it)"
            );
            Ok(false)
        }
        // The same narrow outcome for a sealed claim, which is not edited in
        // place: it keeps no label of this document.
        Err(epigraph_db::DbError::Refused { message, .. })
            if epigraph_db::claim_sealed_code(&message).is_some() =>
        {
            sp.rollback().await.map_err(internal_error)?;
            tracing::warn!(
                claim_id = %claim_id,
                "ingest resolved to a sealed claim; its document labels were NOT added \
                 (the paper still asserts it)"
            );
            Ok(false)
        }
        Err(e) => Err(internal_error(e)),
    }
}

/// The labels this ingest may merge onto a claim it RESOLVED TO: the full set
/// ([`ingest_claim_labels`]) when the ingesting agent is a live writer of that
/// claim's OWNING GROUP, and only `doi:<doi>` (its first entry) otherwise.
///
/// # Why the caller's labels stop at a group it does not write
///
/// The resolved branch is reached by content, not by ownership: an atom
/// converges onto ANY row with its `content_hash` (`ClaimRepository::create_conn`
/// has no author filter), and a document-scoped node onto any row with its
/// (document key, title, path, text) id. `doi:<doi>` is safe on any of them: its fixed
/// prefix can never spell a workflow label. Caller vocabulary is not:
/// `labels: ["resolved"]` on an atom restating another group's backlog item
/// retired it with no `Resolves <id>:` trail, past the claim tools'
/// retirement gate and the HTTP whole-mutation `require_owner_or_admin` bar on
/// `update_labels`. MEASURED on `epigraph_app`
/// (`tests/ingest_caller_labels_foreign_claim.rs`).
///
/// The question is the one every claim-control gate asks (ownership P1: teams
/// own, writers get credit): `owner_group_control_conn` with the `Label` verb,
/// on the walk's own transaction, for the ingesting agent. A writer of a TEAM
/// group therefore labels a colleague's claim that team owns, as
/// `update_labels` lets it; an author that no longer writes the owning group
/// gets `doi:` only. The answer does not depend on the database login: the
/// operator CLI's `Privileged` transaction carries its acting agent's stamp
/// ([`stamp_privileged_ingest`]) and is judged by it. Where that agent could
/// not be resolved the transaction carries none, the predicate answers no one,
/// and caller labels are withheld: fail closed. A claim this walk cannot read
/// is treated as foreign.
///
/// With no caller labels the set is just `[doi:<doi>]` and no read is made, so
/// the default ingest's behaviour and cost are unchanged.
async fn labels_for_resolved_claim<'l>(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    agent_id: Uuid,
    claim_labels: &'l [String],
) -> Result<&'l [String], ServiceError> {
    if claim_labels.len() <= 1 {
        return Ok(claim_labels);
    }
    let owner_group = ClaimRepository::write_target_of(&mut *conn, viewer, claim_id)
        .await
        .map_err(internal_error)?
        .map(|(_, owner_group)| owner_group);
    let held = match owner_group {
        Some(owner_group) => epigraph_db::GroupMembershipRepository::owner_group_control_conn(
            conn,
            agent_id,
            owner_group,
            epigraph_db::ControlVerb::Label,
        )
        .await
        .map_err(internal_error)?,
        None => None,
    };
    if epigraph_db::Control::Writer.admits(held) {
        return Ok(claim_labels);
    }
    tracing::warn!(
        target: "tenancy.scoped_write",
        claim_id = %claim_id,
        owner_group = ?owner_group,
        ingesting_agent = %agent_id,
        withheld = claim_labels.len() - 1,
        "ingest resolved to a claim owned by a group this agent does not write; the caller's \
         labels were NOT added to it (only the document's doi: label is)"
    );
    Ok(&claim_labels[..1])
}

/// The write transaction a document ingest runs in.
///
/// `Stamped` is the production shape: `begin_author_stamped_tx` from the
/// ingesting agent. `Privileged` exists for exactly one caller, the operator
/// `ingest-document` CLI, which runs on `MaintenancePool` (BYPASSRLS): row
/// security judges none of its rows, and the stamp it carries
/// ([`stamp_privileged_ingest`]) only names its acting agent. It is reachable
/// only when the server was built with `Ctx::on_a_privileged_pool`. A server
/// with neither fails
/// closed with `begin_author_stamped_tx`'s refusal.
enum IngestTx<'p> {
    Stamped(epigraph_db::ScopedTx<'p>),
    Privileged(sqlx::Transaction<'static, sqlx::Postgres>),
}

impl std::ops::Deref for IngestTx<'_> {
    type Target = sqlx::PgConnection;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Stamped(tx) => tx,
            Self::Privileged(tx) => tx,
        }
    }
}

impl std::ops::DerefMut for IngestTx<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Stamped(tx) => tx,
            Self::Privileged(tx) => tx,
        }
    }
}

impl IngestTx<'_> {
    async fn commit(self) -> Result<(), ServiceError> {
        match self {
            Self::Stamped(tx) => tx.commit().await.map_err(internal_error),
            Self::Privileged(tx) => tx.commit().await.map_err(internal_error),
        }
    }

    /// End the transaction and give up its locks now, not when the pool next
    /// takes the connection.
    async fn rollback(self) {
        let ended = match self {
            Self::Stamped(tx) => tx.rollback().await.map_err(internal_error),
            Self::Privileged(tx) => tx.rollback().await.map_err(internal_error),
        };
        if let Err(e) = ended {
            tracing::warn!("ingest could not roll back a transaction: {e}");
        }
    }

    /// The tenancy declaration every row of this ingest is owned under — the
    /// same owner rule `submit_claim` / `memorize` apply
    /// (`ClaimRepository::default_decl_for_author`), resolved without ever
    /// minting:
    ///
    /// * an operator-linked agent that is ACTING for its operator (migration
    ///   107's `epigraph_operator_actor`): the OPERATOR's personal group;
    /// * any other author: its OWN personal group, proved live and writable on
    ///   THIS transaction.
    ///
    /// # Why the operator branch comes first
    ///
    /// Once operator binding is armed (migration 122), the claims trigger
    /// refuses a linked agent's claim owned by a group its operator does not
    /// write (`OPL02`). A linked agent's own personal group is such a group.
    /// This arm used to read ONLY that group, so a linked agent that still
    /// held a live membership there passed the synchronous preflight, was
    /// told `queued`, and then lost the whole detached walk to `OPL02` on the
    /// first claim INSERT, where only the server log saw it. A linked agent
    /// with no personal group of its own was refused outright. The operator
    /// branch is what `default_decl_for_author` has done since migration 107;
    /// this arm predated it and was never re-pointed.
    ///
    /// # Why not call `ClaimRepository::default_decl_for_author`
    ///
    /// That helper resolves through `ensure_personal_group`, which on migration
    /// 077's body revived a revoked admin membership (`ON CONFLICT … DO UPDATE
    /// SET revoked_at = NULL, role = 'admin'`, hard constraint #3). Migration
    /// 105 makes it refuse instead, but this arm stays a PURE READ: on a
    /// transaction stamped from the author, "not visible" already means "no
    /// LIVE membership", and a read-only check can refuse with the
    /// operator-facing reason without spending the function's RAISE on an
    /// ingest transaction. So it mirrors that helper's ORDER with reads and
    /// refusals only.
    ///
    /// `begin_author_stamped_tx` only proves the author has SOME writable
    /// group, and "some writable group is not the same question"
    /// (`epigraph_ingest_executor::system_agent_write_authority` says so for
    /// its own agent). MEASURED by review, on the real binary as `epigraph_app`:
    /// server agent revoked in its personal group but a live `writer` in a team
    /// group, `ingest_document_inline` twice — `personal:admin(revoked)` became
    /// `personal:admin(live)` and +3 / +4 claims committed under it.
    ///
    /// So on the Stamped arm this is, in order, the claims trigger's own
    /// questions asked before anything is written:
    /// 1. [`epigraph_db::AgentRepository::require_bound_author`] — an author
    ///    bound to no registered human operator is refused by name (`OPL01`)
    ///    once armed; quiet when unarmed. Asked FIRST and of every author,
    ///    because an acting link (step 2) does not read the human registry: a
    ///    link whose operator was de-registered still acts, and still does not
    ///    bind.
    /// 2. [`epigraph_db::AgentRepository::operator_actor`] (a definer read) —
    ///    `Some` gives the operator's personal group. An acting link means the
    ///    agent AND the operator hold live writer/admin rows there, so the
    ///    trigger's writer-scope check passes and the stamp carries the group.
    /// 3. Otherwise [`epigraph_db::GroupMembershipRepository::visible_personal_group_conn`]
    ///    — `None` means no live membership; refuse (`OPL02`, by name, when
    ///    the agent is live-linked: its link is not acting and it has no group
    ///    it may write).
    /// 4. [`epigraph_db::AgentRepository::require_writer_authority`] with the
    ///    author as the writer — the trigger's writer-scope question on the
    ///    resolved group. A live link that is NOT acting (the operator revoked
    ///    the agent's row in its group, or no longer holds the group itself)
    ///    falls back to the agent's own personal group, which its operator
    ///    does not write: `OPL02`. So does an author bound only through the
    ///    client allowlist (migration 149), whose own personal group is not
    ///    one its human writes. Quiet for an unlinked agent and when unarmed.
    /// 5. [`epigraph_db::GroupMembershipRepository::session_can_write_group_conn`]
    ///    — `group = ANY(epigraph_writable_groups())` on the same transaction,
    ///    the exact question migration 077's `WITH CHECK` will ask of every row;
    ///    a live `reader` membership fails it; refuse.
    ///
    /// Every refusal here reaches the caller synchronously, because
    /// [`preflight_write_authority`] runs this same check before the detached
    /// walk is spawned and before the `papers` row is written.
    ///
    /// The Privileged arm (the operator CLI on `MaintenancePool`, BYPASSRLS)
    /// calls `default_decl_for_author`: no row check will ask whether the stamp
    /// writes the group, so there is nothing for this arm to prove. Since
    /// batch F that helper no longer reads the group on the caller's connection
    /// first, so an operator ingest authored by an agent whose personal
    /// membership is REVOKED is refused (`DbError::MembershipRevoked`) instead
    /// of being owned by the group the agent was revoked from.
    async fn owner_decl(
        &mut self,
        agent_id: Uuid,
        tool_name: &'static str,
        resolution: &epigraph_db::ChoiceResolution,
    ) -> Result<epigraph_core::TenancyDecl, ServiceError> {
        let tx = match self {
            Self::Privileged(tx) => {
                let home = ClaimRepository::default_decl_for_author(tx, agent_id)
                    .await
                    .map_err(crate::errors::db_caller_error)?
                    .owner_group_bind()
                    .ok_or_else(|| {
                        crate::errors::internal_error_text(format!(
                            "{tool_name}: the author's home group did not resolve"
                        ))
                    })?;
                return Ok(resolution.decl(home));
            }
            Self::Stamped(tx) => tx,
        };
        let refuse = |why: String| {
            tracing::error!(
                target: "tenancy.scoped_write",
                tool = tool_name,
                author = %agent_id,
                "{why}"
            );
            ServiceError::NoWriteAuthority(format!("{tool_name}: {why}"))
        };
        // 1. The claims trigger's first question, asked of EVERY author: is it
        //    bound to a registered human operator? OPL01 by name once armed.
        //    Unconditional, because an acting link (107) does not read the
        //    human registry: a link whose operator was de-registered still
        //    "acts", and only this check sees that it no longer binds.
        epigraph_db::AgentRepository::require_bound_author(tx, agent_id)
            .await
            .map_err(crate::errors::db_caller_error)?;
        // 2. Operator-linked and ACTING: the operator's personal group.
        let group = if let Some(link) = epigraph_db::AgentRepository::operator_actor(tx, agent_id)
            .await
            .map_err(crate::errors::db_caller_error)?
        {
            link.operator_group_id
        } else {
            // 3. The author's own personal group, a pure read.
            let Some(own) =
                epigraph_db::GroupMembershipRepository::visible_personal_group_conn(tx, agent_id)
                    .await
                    .map_err(internal_error)?
            else {
                // A live-linked agent whose link is not acting has no group
                // it may write: say that (OPL02), not "restore your personal
                // membership", which would not help.
                let binding = epigraph_db::AgentRepository::author_binding(tx, agent_id)
                    .await
                    .map_err(crate::errors::db_caller_error)?;
                if binding.as_deref() == Some(epigraph_db::LIVE_LINK_BINDING) {
                    let why = format!(
                        "the ingesting agent ({agent_id}) is operator-linked, but its link is not \
                         acting (its membership in its operator's personal group was revoked, or \
                         the operator no longer holds that group), and it has no personal group \
                         of its own; a linked agent writes only where its operator writes. \
                         Nothing was written"
                    );
                    tracing::error!(
                        target: "tenancy.scoped_write",
                        tool = tool_name,
                        author = %agent_id,
                        "{why}"
                    );
                    return Err(crate::errors::db_caller_error(
                        epigraph_db::DbError::OperatorScopeRefused { message: why },
                    ));
                }
                return Err(refuse(format!(
                    "the ingesting agent ({agent_id}) holds no LIVE membership of its personal \
                     group, which owns every row this ingest would write. Refusing: if the \
                     membership was revoked, restoring it is an operator decision, and nothing on \
                     this path will restore it. Nothing was written"
                )));
            };
            own
        };
        // 4. The trigger's own writer-scope question on the resolved group
        //    (bound writer, writer scope, attribution; the author IS the
        //    writer here). OPL02 by name for a live link that is not acting
        //    (its fallback is a group its operator does not write), an author
        //    bound only through the client allowlist (149: its own group is
        //    not one its human writes), and a retired link under the valve.
        epigraph_db::AgentRepository::require_writer_authority(tx, agent_id, Some(agent_id), group)
            .await
            .map_err(crate::errors::db_caller_error)?;
        // 5. The stamp must carry the owner group (077's WITH CHECK).
        let writable =
            epigraph_db::GroupMembershipRepository::session_can_write_group_conn(tx, group)
                .await
                .map_err(|e| {
                    crate::errors::internal_error_logged(
                        format!("{tool_name}: writable-group check"),
                        e,
                    )
                })?;
        if !writable {
            return Err(refuse(format!(
                "the ingesting agent ({agent_id}) holds a live but READ-ONLY membership of the \
                 group that owns every row this ingest would write ({group}: its own personal \
                 group, or its operator's when it is operator-linked), so every INSERT would be \
                 refused. Nothing was written"
            )));
        }
        // 6. The caller's visibility (docs/tenancy/claim-visibility-controls.md).
        //    The home group checked above owns a private or public ingest. A
        //    TEAM ingest is owned by the team, so the trigger's writer scope and
        //    077's WITH CHECK are asked again of the team, on this transaction
        //    (begun with the D-V3 grant when the author writes it through its
        //    human).
        if let Some(team) = resolution.team() {
            epigraph_db::AgentRepository::require_writer_authority(
                tx,
                agent_id,
                Some(agent_id),
                team,
            )
            .await
            .map_err(crate::errors::db_caller_error)?;
            let team_writable =
                epigraph_db::GroupMembershipRepository::session_can_write_group_conn(tx, team)
                    .await
                    .map_err(|e| {
                        crate::errors::internal_error_logged(
                            format!("{tool_name}: team writable-group check"),
                            e,
                        )
                    })?;
            if !team_writable {
                return Err(refuse(format!(
                    "the ingesting agent ({agent_id}) cannot write team {team} on this \
                     transaction. Nothing was written"
                )));
            }
        }
        Ok(resolution.decl(group))
    }
}

/// Embed the claims a document ingest just CREATED, in a detached task, and
/// store each vector as the ingest wrote the claim: stamped from the
/// ingesting `author`, widened by the ingest's team-write `grant`.
///
/// The claims used to go through `McpEmbedder::embed_and_store`, whose store
/// path resolves a claim's author by reading the row as PUBLIC. A document
/// ingest's claims have gone to the author's team (or stayed private) by
/// default, never silently public, so
/// for a default ingest that read found nothing and every background embed
/// was refused with only a WARN (backlog 46902f71). `submit_claim`, `memorize`
/// and workflow ingest were each moved off that path for this reason; the two
/// document walkers were not.
///
/// `embed_queue` holds only claims this ingest inserted (a dedup-converged
/// claim never enters it), so the ingesting author is the writer of every
/// row. A server on a DECLARED privileged pool has no `ScopedPool` to stamp;
/// there the embedder's own store path (the privileged pool) is the right one,
/// as before.
///
/// Best-effort (CLAUDE.md "Embedding policy"): a failure is warned with its
/// cause and the claim stays stored.
///
/// Returns how many embeddings were QUEUED, which is what the walk's response
/// reports (backlog fdacc14f): a stored count is unknowable when the response
/// is built. 0 when the queue is empty or this server has no embedding
/// provider ([`IngestHost::embeddings_disabled`]); then no task is spawned,
/// because every provider call would fail, and one WARN says so.
fn spawn_ingest_embeds<H: IngestHost>(
    server: &H,
    author: Uuid,
    grant: Option<epigraph_db::TeamWriteGrant>,
    embed_queue: Vec<(Uuid, String)>,
    tool_name: &'static str,
) -> usize {
    if embed_queue.is_empty() {
        return 0;
    }
    if server.embeddings_disabled() {
        tracing::warn!(
            tool = tool_name,
            claims = embed_queue.len(),
            "embeddings are disabled on this server (no provider key), so the claims this \
             ingest created carry no vector until the maintenance backfill reaches them"
        );
        return 0;
    }
    let queued = embed_queue.len();
    // The whole server, as the detached walk takes it: the stamped store needs
    // its `ScopedPool` and its embedder, and reaches the pool only inside
    // `claim_helper`, where every author-stamped store already does.
    let bg = server.clone();
    // Tracked, so a stdio process waits for the vectors before it exits
    // (`crate::background`, backlog b928ccc1).
    server.ctx().background.spawn(async move {
        let (mut stored, total) = (0usize, embed_queue.len());
        for (id, content) in embed_queue {
            let embedded = if bg.ctx().scoped.is_some() {
                crate::claims::embed_claim_author_stamped_for(
                    &bg,
                    author,
                    id,
                    &content,
                    None,
                    tool_name,
                    grant.as_ref(),
                )
                .await
            } else {
                // A DECLARED privileged pool: no stamp to take; the embedder's
                // own store path is that pool.
                bg.embed_and_store(id, &content).await
            };
            if embedded {
                stored += 1;
            } else {
                tracing::warn!(
                    tool = tool_name,
                    "background embedding failed for claim {id}"
                );
            }
        }
        if stored < total {
            tracing::warn!(
                tool = tool_name,
                stored,
                queued = total,
                "document ingest embedded fewer claims than it queued; the rest are current \
                 claims with no vector until a backfill reaches them"
            );
        }
    });
    queued
}

/// Stamp the operator CLI's privileged ingest transaction with its acting
/// agent: the signer, whose key the CLI holds and whom the ingest already
/// credits. The groups are the ones `Viewer::resolve` reads for that agent
/// from its live memberships, never an argument and never the login. A D-V3
/// team grant is not added: no row check runs here to need it, and the `Label`
/// control rule reaches the operator's teams itself (migration 392).
///
/// # What the stamp decides
///
/// * `owner_group_control_conn`: whether the caller's `labels` merge onto a
///   claim the ingest converges onto ([`labels_for_resolved_claim`]). Without a
///   principal it answers no one (backlog b5061e27).
/// * the edges trigger (migration 482's `epigraph_edges_tenancy`):
///   `writer_group_id` records the agent's home group instead of NULL, and a
///   public edge with an evidence end, or from a world-owned public claim, is
///   owned by that group instead of the world, as on every service ingest
///   ("Who owns an edge between public nodes (120, 413, 482)",
///   docs/tenancy.md).
///
/// # Why it narrows nothing
///
/// Every other trigger and definer on this path that reads the principal
/// answers a session that bypasses row security before it looks at one, or
/// decides the same with or without it: the claims operator binding (389),
/// retirement record (398), supersedes (117) and candidate-state (417) guards,
/// the writer-owner attach (114), the authored-source (391) and root-attach
/// (407) edge guards, the role and scope agent doors (166, 370), the
/// operator-team guards (392, 415), the membership and paper-ingest definers,
/// and `foreign_attach`'s predicate for beliefs and frames. So an agent that
/// writes NO group is stamped too, where `begin_author_stamped_tx` refuses it:
/// refusing here would take away an ingest the operator can run.
///
/// # Read on this transaction, in a savepoint that never commits
///
/// The groups are read on `tx` itself (`Viewer::resolve_conn`), so the ingest
/// takes no second connection. The read stamps the agent as principal to be
/// answered at all, and on a database without migration 234 it answers after a
/// statement error; so it runs in a savepoint rolled back whatever it answers.
/// What the transaction carries afterwards is [`epigraph_db::stamp_transaction_as`]'s
/// stamp or nothing.
///
/// # An agent that cannot be resolved
///
/// No stamp, and a warning: the ingest runs as it did before, its converged
/// claims' caller labels are withheld and counted, and its edges name no
/// writer.
///
/// # Errors
/// `Internal` for a failed stamp, or a savepoint that cannot be opened or
/// rolled back (the transaction's state is then unknown).
pub async fn stamp_privileged_ingest(
    tx: &mut sqlx::PgConnection,
    agent_id: Uuid,
    tool_name: &'static str,
) -> Result<(), ServiceError> {
    use sqlx::Acquire;
    let savepoint_failed = |e: sqlx::Error| {
        crate::errors::internal_error_logged(
            format!("{tool_name}: the savepoint around the agent's group read failed"),
            e,
        )
    };
    let mut sp = tx.begin().await.map_err(savepoint_failed)?;
    let viewer = epigraph_db::visibility::Viewer::resolve_conn(&mut sp, agent_id).await;
    // Before the answer is looked at: an `Err` and an `Ok` both need it.
    sp.rollback().await.map_err(savepoint_failed)?;
    let viewer = match viewer {
        Ok(viewer) => viewer,
        Err(e) => {
            tracing::warn!(
                target: "tenancy.scoped_write",
                tool = tool_name,
                agent = %agent_id,
                error = %e,
                "could not resolve the ingesting agent's groups, so this privileged ingest \
                 carries NO principal: the caller's labels will be withheld from every claim it \
                 converges onto, and its edges will record no writer"
            );
            return Ok(());
        }
    };
    epigraph_db::stamp_transaction_as(tx, &viewer)
        .await
        .map_err(|e| {
            crate::errors::internal_error_logged(
                format!("{tool_name}: could not stamp the ingest transaction"),
                e,
            )
        })
}

async fn begin_ingest_tx<'p>(
    server: &'p Ctx,
    author: crate::write_identity::WriteIdentity,
    tool_name: &'static str,
    grant: Option<&epigraph_db::TeamWriteGrant>,
) -> Result<IngestTx<'p>, ServiceError> {
    if server.scoped.is_none() {
        if let Some(reason) = server.privileged_pool {
            tracing::info!(
                tool = tool_name,
                reason = reason,
                "document ingest on a DECLARED privileged pool: its own transaction, no row checks"
            );
            let mut tx = server.pool.begin().await.map_err(|e| {
                crate::errors::internal_error_logged(
                    format!("{tool_name}: could not begin a transaction"),
                    e,
                )
            })?;
            stamp_privileged_ingest(&mut tx, author.agent_id(), tool_name).await?;
            return Ok(IngestTx::Privileged(tx));
        }
    }
    Ok(IngestTx::Stamped(
        crate::ctx::begin_author_stamped_tx_for(server, author, tool_name, grant).await?,
    ))
}

/// SQLSTATE 42501 — `new row violates row-level security policy`.
fn is_rls_refusal(e: &epigraph_db::DbError) -> bool {
    matches!(
        e,
        epigraph_db::DbError::QueryFailed { source: sqlx::Error::Database(d) }
            if d.code().as_deref() == Some("42501")
    )
}

/// What became of one claim-to-claim plan edge ([`write_claim_link`]).
enum ClaimLink {
    /// Written now, or already there (`false`).
    Written(epigraph_db::EdgeRow, bool),
    /// Refused as an attach above another group's ROOT (migration 407,
    /// `DCR01`; a `decomposes_to` only).
    RootAttachRefused,
    /// Refused because the SOURCE claim is another group's public claim
    /// (migration 482, `LNK01`).
    SourceRefused,
}

/// Write one claim-to-claim plan edge, or answer which of the database's two
/// refusals of such an edge it met.
///
/// `LNK01` is met the same way as the `DCR01` case below, from the other end:
/// the document's atom converged on a public claim of a group this agent does
/// not write, and the document states a link FROM it. That link would be the
/// other group's, so it is left out and named in the response; the claim is
/// still the paper's (`asserts`), and the rest of the document is written.
///
/// # Why the walk skips it instead of failing
///
/// A document's atom converges by content onto ANY existing row with its
/// `content_hash`, so a document repeating a claim someone filed on its own
/// (a standalone claim: no public parent) resolves to that claim, and the
/// walk's `paragraph -decomposes_to-> claim` edge would attach above a root.
/// When the claim's group is one this agent does not write, the guard is
/// right to refuse that edge: it would change what the other group's tree is
/// for every reader. Propagating the refusal aborted the WHOLE document for
/// one converged atom (no papers row, no claims, no edges). The narrower
/// outcome keeps both rules: the edge is not written, the claim stays the
/// root it was, and the paper still `asserts` it and records this ingest of
/// it (written before this step). `decompose_claims` skips such an atom the
/// same way.
///
/// # Why a SAVEPOINT
///
/// As [`label_resolved_claim`]: without its own savepoint the refused INSERT
/// would abort the walk's transaction and its COMMIT would roll everything
/// back. Only DCR01 and LNK01 are swallowed; every other error fails the
/// document.
async fn write_claim_link(
    conn: &mut sqlx::PgConnection,
    key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    source_id: Uuid,
    target_id: Uuid,
    relationship: &str,
    properties: serde_json::Value,
) -> Result<ClaimLink, ServiceError> {
    use sqlx::Acquire;
    let mut sp = conn.begin().await.map_err(internal_error)?;
    match EdgeRepository::create_if_absent_including_retracted_signed_conn(
        &mut sp,
        key,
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
    {
        Ok((row, was_created)) => {
            sp.commit().await.map_err(internal_error)?;
            Ok(ClaimLink::Written(row, was_created))
        }
        Err(e) if e.is_decomposes_to_root_attach_refusal() => {
            sp.rollback().await.map_err(internal_error)?;
            Ok(ClaimLink::RootAttachRefused)
        }
        Err(e) if e.is_source_claim_link_refusal() => {
            sp.rollback().await.map_err(internal_error)?;
            Ok(ClaimLink::SourceRefused)
        }
        Err(e) => Err(internal_error(e)),
    }
}

/// One plan edge the walk wrote, carried out of the walk's transaction so its
/// DS factor can be wired post-commit ([`DsHalfRun`]).
struct PlanEdgeForDs {
    edge_id: Uuid,
    was_created: bool,
    source_id: Uuid,
    source_type: String,
    target_id: Uuid,
    target_type: String,
    relationship: String,
    /// The DS half still has to give it a factor ([`belief_edges`]).
    needs_factor: bool,
}

/// The edges of `written` (the plan edges a walk wrote or found) that carry
/// belief: between two claims, of an epistemic relationship, in force. Each
/// edge once: two plan relationships can name one edge. Those without a factor
/// are marked for the DS half; the others only place them in
/// [`factor_order`], which is then the same however much of the half an
/// earlier ingest completed.
///
/// An edge that is waiting for review, or whose source claim is, carries none
/// (migration 417): the wire stores nothing for it and its commit wires it, so
/// it is left out here and not counted as missing a factor.
///
/// # Errors
/// An internal error when a read fails (the walk's transaction is then
/// unusable and nothing commits).
async fn belief_edges(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    written: Vec<PlanEdgeForDs>,
) -> Result<Vec<PlanEdgeForDs>, ServiceError> {
    use epigraph_engine::sheaf::{
        restriction_kind_with_profile, RestrictionKind, RestrictionProfile,
    };
    let profile = RestrictionProfile::scientific();
    let mut seen: HashSet<Uuid> = HashSet::new();
    let mut carrying = Vec::new();
    for mut edge in written {
        if edge.source_type != "claim"
            || edge.target_type != "claim"
            || matches!(
                restriction_kind_with_profile(&edge.relationship, &profile),
                RestrictionKind::Neutral
            )
            || !seen.insert(edge.edge_id)
        {
            continue;
        }
        if !edge.was_created {
            if !EdgeRepository::is_in_force(&mut *conn, edge.edge_id)
                .await
                .map_err(internal_error)?
            {
                continue;
            }
            edge.needs_factor = !epigraph_db::MassFunctionRepository::exists_for_edge(
                &mut *conn,
                viewer,
                edge.edge_id,
            )
            .await
            .map_err(internal_error)?;
        }
        carrying.push(edge);
    }
    let sources: Vec<Uuid> = carrying.iter().map(|e| e.source_id).collect();
    let ids: Vec<Uuid> = carrying.iter().map(|e| e.edge_id).collect();
    let uncommitted = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut *conn, viewer, &sources, &ids,
    )
    .await
    .map_err(internal_error)?;
    carrying.retain(|e| !uncommitted.contains(e.edge_id) && !uncommitted.contains(e.source_id));
    Ok(carrying)
}

/// A step of [`factor_order`]: indices into the edges it was given.
#[derive(Debug, PartialEq, Eq)]
pub struct FactorStep {
    /// Indices into the edges, in wiring order.
    pub edges: Vec<usize>,
    /// The edges lie on cycles through one another, so none of their sources
    /// is settled before all of them are wired.
    pub cyclic: bool,
}

/// The order to wire `edges` (`(source, target)`) in: every edge into a claim
/// before any edge out of it, so that each factor is taken from a belief no
/// later edge of the document moves. Claims on a cycle have no such order
/// among themselves: the edges between them are one step, in the order given,
/// before any edge that leaves them.
///
/// The claims' strongly connected components in topological order (Kosaraju,
/// iterative: a chain may be as long as the document).
#[must_use]
pub fn factor_order(edges: &[(Uuid, Uuid)]) -> Vec<FactorStep> {
    let mut index: HashMap<Uuid, usize> = HashMap::new();
    let ends: Vec<(usize, usize)> = edges
        .iter()
        .map(|&(source, target)| {
            let next = index.len();
            let source = *index.entry(source).or_insert(next);
            let next = index.len();
            (source, *index.entry(target).or_insert(next))
        })
        .collect();
    let mut outgoing = vec![Vec::new(); index.len()];
    let mut incoming = vec![Vec::new(); index.len()];
    for &(source, target) in &ends {
        outgoing[source].push(target);
        incoming[target].push(source);
    }

    // Depth first along the edges: a claim is finished after all it reaches.
    let mut finished = Vec::with_capacity(index.len());
    let mut visited = vec![false; index.len()];
    for start in 0..index.len() {
        if std::mem::replace(&mut visited[start], true) {
            continue;
        }
        let mut path = vec![(start, 0_usize)];
        while let Some((claim, followed)) = path.last_mut() {
            if let Some(&next) = outgoing[*claim].get(*followed) {
                *followed += 1;
                if !std::mem::replace(&mut visited[next], true) {
                    path.push((next, 0));
                }
            } else {
                finished.push(*claim);
                path.pop();
            }
        }
    }
    // Then against the edges, last finished first: each search finds one
    // component, and the components come out in topological order.
    let mut component: Vec<Option<usize>> = vec![None; index.len()];
    let mut components = 0_usize;
    for &start in finished.iter().rev() {
        if component[start].is_some() {
            continue;
        }
        component[start] = Some(components);
        let mut open = vec![start];
        while let Some(claim) = open.pop() {
            for &previous in &incoming[claim] {
                if component[previous].is_none() {
                    component[previous] = Some(components);
                    open.push(previous);
                }
            }
        }
        components += 1;
    }

    // Per component, in order: the edges inside it, then the ones leaving it.
    let mut inside = vec![Vec::new(); components];
    let mut leaving = vec![Vec::new(); components];
    for (i, &(source, target)) in ends.iter().enumerate() {
        let Some(from) = component[source] else {
            continue; // every claim has a component
        };
        if component[target] == Some(from) {
            inside[from].push(i);
        } else {
            leaving[from].push(i);
        }
    }
    inside
        .into_iter()
        .zip(leaving)
        .flat_map(|(inside, leaving)| {
            [
                FactorStep {
                    edges: inside,
                    cyclic: true,
                },
                FactorStep {
                    edges: leaving,
                    cyclic: false,
                },
            ]
        })
        .filter(|step| !step.edges.is_empty())
        .collect()
}

/// How many atoms, or edges, one transaction of the DS half wires at most.
/// Each holds the claims it writes until it commits, so this bounds how long
/// any other writer of one of them waits.
pub const DS_BATCH: usize = 10;

/// How many of `claims` (the claims the next items write, in wiring order) the
/// next batch takes: up to [`DS_BATCH`], and either only claims the session can
/// lock up front, or one claim it cannot (`not_lockable`), however often. A
/// claim that cannot be locked up front is locked by its first write, and a
/// batch must then hold no other claim (see [`DsHalfRun`]).
fn ds_batch_len(claims: &[Uuid], not_lockable: &HashSet<Uuid>) -> usize {
    let Some(first) = claims.first() else {
        return 0;
    };
    let alone = not_lockable.contains(first);
    claims
        .iter()
        .take(DS_BATCH)
        .take_while(|claim| {
            if alone {
                *claim == first
            } else {
                !not_lockable.contains(claim)
            }
        })
        .count()
}

/// The edges to wire as [`factor_order`] has them, in runs: the steps between
/// two cyclic ones are one run, so a batch may span them. `true` for a cyclic
/// step. Edges that need no factor are left out.
fn factor_runs(edges: &[PlanEdgeForDs]) -> Vec<(Vec<usize>, bool)> {
    let ends: Vec<(Uuid, Uuid)> = edges.iter().map(|e| (e.source_id, e.target_id)).collect();
    let mut runs: Vec<(Vec<usize>, bool)> = Vec::new();
    for step in factor_order(&ends) {
        let open: Vec<usize> = step
            .edges
            .into_iter()
            .filter(|&i| edges[i].needs_factor)
            .collect();
        match runs.last_mut() {
            Some((run, false)) if !step.cyclic => run.extend(open),
            _ => runs.push((open, step.cyclic)),
        }
    }
    runs
}

/// What the DS half made of an edge it was to give a factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FactorState {
    /// The half stopped before the edge, held it back because its source's
    /// belief is incomplete, or the wire carried nothing.
    Missing,
    /// The wire failed, and was undone alone.
    Failed,
    /// The source holds no belief to propagate.
    SourceFactorless,
    /// The edge has its factor.
    Wired,
}

/// How many edges are still waiting for a factor, given each edge's `state`
/// (`None`: it needed none). Every one without a factor counts, except where
/// its source can never hold a belief: a node of the document's structure
/// (`structural`: an ingest gives only atoms a mass of their own) that no edge
/// still waiting leads into.
fn factors_missing(
    edges: &[(Uuid, Uuid)],
    states: &[Option<FactorState>],
    structural: &HashSet<Uuid>,
) -> usize {
    let mut open: Vec<(Uuid, Uuid)> = Vec::new();
    let mut idle: Vec<(Uuid, Uuid)> = Vec::new();
    for (&edge, state) in edges.iter().zip(states) {
        match state {
            None | Some(FactorState::Wired) => {}
            Some(FactorState::SourceFactorless) if structural.contains(&edge.0) => idle.push(edge),
            Some(_) => open.push(edge),
        }
    }
    let mut fed: HashSet<Uuid> = open.iter().map(|(_, target)| *target).collect();
    loop {
        let (waiting, rest): (Vec<_>, Vec<_>) = idle
            .into_iter()
            .partition(|(source, _)| fed.contains(source));
        if waiting.is_empty() {
            return open.len();
        }
        fed.extend(waiting.iter().map(|(_, target)| *target));
        open.extend(waiting);
        idle = rest;
    }
}

/// Add to `claims` every claim that an edge of `edges` leads to from one of
/// them, through any number of edges.
fn close_downstream(claims: &mut HashSet<Uuid>, edges: &[PlanEdgeForDs]) {
    if claims.is_empty() {
        return;
    }
    let mut outgoing: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for e in edges {
        outgoing.entry(e.source_id).or_default().push(e.target_id);
    }
    let mut open: Vec<Uuid> = claims.iter().copied().collect();
    while let Some(claim) = open.pop() {
        for &next in outgoing.get(&claim).into_iter().flatten() {
            if claims.insert(next) {
                open.push(next);
            }
        }
    }
}

/// Whether a write failed because the BBA that holds its key was retracted
/// (`RT07`): a person's decision, which leaves the claim's belief as it is
/// meant to be, not incomplete.
fn is_withdrawn(cause: &str) -> bool {
    cause.contains(epigraph_db::errors::RETRACTED_BBA_REWRITE_PREFIX)
}

/// How often a batch of the DS half that lost a lock conflict is repeated, and
/// the pause before the first repeat (each later one waits that much longer).
const DS_BATCH_REPEATS: u32 = 4;
const DS_BATCH_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);

/// Whether a batch that ended with `cause` lost a lock conflict and is to be
/// repeated: after a pause, and [`DS_BATCH_REPEATS`] times at most.
async fn gives_way(cause: &str, repeats: &mut u32) -> bool {
    if *repeats >= DS_BATCH_REPEATS || !epigraph_db::names_lock_conflict(cause) {
        return false;
    }
    *repeats += 1;
    tokio::time::sleep(DS_BATCH_PAUSE * *repeats).await;
    true
}

/// What the caller is told of the `cause` that stopped the DS half. A fixed
/// word: the cause itself may quote what the database was given.
fn stop_reason(cause: &str) -> &'static str {
    if epigraph_db::names_lock_conflict(cause) {
        "lock_conflict"
    } else {
        "error"
    }
}

/// How many of `edges` had their factor before this ingest (`states`: `None`)
/// from a belief it has since added to: their source was given a mass or a
/// factor here, or such an edge leads to it. A factor is taken once, so each
/// still carries the earlier belief.
fn factors_outdated(
    edges: &[PlanEdgeForDs],
    states: &[Option<FactorState>],
    wired_atoms: Vec<Uuid>,
) -> usize {
    let mut moved: HashSet<Uuid> = wired_atoms.into_iter().collect();
    moved.extend(
        edges
            .iter()
            .zip(states)
            .filter(|(_, state)| **state == Some(FactorState::Wired))
            .map(|(e, _)| e.target_id),
    );
    close_downstream(&mut moved, edges);
    edges
        .iter()
        .zip(states)
        .filter(|(e, state)| state.is_none() && moved.contains(&e.source_id))
        .count()
}

/// What [`DsHalfRun::edge_batch`] committed.
struct EdgeBatch {
    /// How many edges it covered.
    len: usize,
    /// What it made of each, by its index.
    states: Vec<(usize, FactorState)>,
    /// [`DsHalfRun::incomplete`] after it.
    incomplete: HashSet<Uuid>,
}

/// What [`DsHalfRun::run`] stored.
#[derive(Default)]
struct DsHalf {
    /// Atoms given their own BBA, and the default frame; `None` when there
    /// were none to wire, or no batch of them committed.
    atoms: Option<usize>,
    frame_id: Option<Uuid>,
    /// The atoms given their BBA here.
    wired_atoms: Vec<Uuid>,
    /// The atoms and edges whose write failed.
    failures: Vec<BeliefWriteFailure>,
    /// Why the half stopped early, if it did. What it had committed stays.
    stopped: Option<String>,
}

/// The DS half of a document walk: the BBA of every atom in `atoms`, then the
/// factor of every edge in `edges` that needs one, each claim's incoming edges
/// before its outgoing ones ([`factor_order`]). An edge factor is a snapshot of
/// its source's belief, so this order is what makes a first ingest and a
/// re-ingest store the same masses.
///
/// In batches, each a transaction of its own that locks the claims it writes
/// in id order before its first write, and holds them only until it commits
/// ([`DS_BATCH`]). The wiring order is the document's, which two walks sharing
/// claims do not share; but a batch waits for a claim only before it holds a
/// later one, so two walks never wait for each other. A claim the session may
/// write a belief onto but not lock (another group's public claim) is not in
/// that order: a batch that writes one writes no other claim. Atoms are taken
/// by the name of their declared frame, so that two walks creating the same
/// frames create them in one order too.
///
/// A batch that cannot be stored stops the half: an edge after it could take
/// its factor from a source that is not settled, and an edge that has a factor
/// is never wired again. A re-ingest takes up what is left, in the same order.
/// A batch that lost a lock conflict is repeated first ([`DS_BATCH_REPEATS`]).
///
/// An atom or an edge that fails otherwise is undone alone, logged and reported
/// ([`DsHalf::failures`]), and the claim it was for is `incomplete`, with every
/// claim the document's edges lead to from it: no factor is taken from the
/// belief of one, so those edges wait for the re-ingest that completes it.
struct DsHalfRun<'a> {
    server: &'a Ctx,
    author: crate::write_identity::WriteIdentity,
    grant: Option<&'a epigraph_db::TeamWriteGrant>,
    agent_id: Uuid,
    edges: &'a [PlanEdgeForDs],
    /// One per edge of `edges`; `None` where it needs no factor.
    states: Vec<Option<FactorState>>,
    not_lockable: HashSet<Uuid>,
    /// The claims whose belief lacks a part this half failed to store.
    incomplete: HashSet<Uuid>,
}

impl<'a> DsHalfRun<'a> {
    async fn run(
        &mut self,
        viewer: &epigraph_db::visibility::Viewer,
        mut atoms: Vec<BatchDsEntry>,
    ) -> DsHalf {
        let mut half = DsHalf::default();
        atoms.sort_by(|a, b| {
            let frame = |e: &BatchDsEntry| e.axis.as_ref().map(|axis| axis.frame.clone());
            (frame(a), a.claim_id).cmp(&(frame(b), b.claim_id))
        });
        let wired = async {
            self.wire_atoms(viewer, &atoms, &mut half).await?;
            self.wire_edges(viewer, &mut half).await
        }
        .await;
        half.stopped = wired.err();
        half
    }

    /// Begin the batch that writes the first of `claims`: its transaction,
    /// holding its claims, and how many of `claims` it covers. `edges` are the
    /// edges it wires, one per claim, or empty: the pairs of its symmetric ones
    /// are locked before the claims (`EdgeRepository::lock_symmetric_pairs_conn`
    /// states the order).
    async fn begin_batch(
        &mut self,
        viewer: &epigraph_db::visibility::Viewer,
        claims: &[Uuid],
        edges: &[usize],
    ) -> Result<(IngestTx<'a>, usize), String> {
        loop {
            let len = ds_batch_len(claims, &self.not_lockable);
            let batch = &claims[..len];
            let mut tx =
                begin_ingest_tx(self.server, self.author, "ingest_document_ds", self.grant)
                    .await
                    .map_err(|e| e.to_string())?;
            let pairs: Vec<(Uuid, Uuid, &str)> = edges
                .iter()
                .take(len)
                .map(|&i| &self.edges[i])
                .map(|e| (e.source_id, e.target_id, e.relationship.as_str()))
                .collect();
            EdgeRepository::lock_symmetric_pairs_conn(&mut tx, &pairs)
                .await
                .map_err(|e| e.to_string())?;
            let locked: HashSet<Uuid> =
                ClaimRepository::current_state_locked(&mut *tx, viewer, batch)
                    .await
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect();
            if batch.iter().all(|c| locked.contains(c)) || batch.iter().all(|c| *c == batch[0]) {
                return Ok((tx, len));
            }
            // Nothing is written yet: the locks go with `tx`, and the claims
            // it could not lock get batches of their own.
            self.not_lockable
                .extend(batch.iter().filter(|c| !locked.contains(c)));
        }
    }

    async fn wire_atoms(
        &mut self,
        viewer: &epigraph_db::visibility::Viewer,
        atoms: &[BatchDsEntry],
        half: &mut DsHalf,
    ) -> Result<(), String> {
        let claims: Vec<Uuid> = atoms.iter().map(|a| a.claim_id).collect();
        let mut done = 0_usize;
        while done < atoms.len() {
            let mut repeats = 0;
            let (len, batch) = loop {
                match self
                    .atom_batch(viewer, &claims[done..], &atoms[done..])
                    .await
                {
                    Err(e) if gives_way(&e, &mut repeats).await => {}
                    answer => break answer?,
                }
            };
            *half.atoms.get_or_insert(0) += batch.wired.len();
            half.frame_id = Some(batch.frame_id);
            half.wired_atoms.extend(batch.wired);
            for (claim_id, cause) in batch.failed {
                if !is_withdrawn(&cause) {
                    self.incomplete.insert(claim_id);
                }
                half.failures
                    .push(BeliefWriteFailure::new("claim", claim_id));
            }
            done += len;
        }
        close_downstream(&mut self.incomplete, self.edges);
        Ok(())
    }

    /// One batch of [`Self::wire_atoms`], the first of `atoms` (`claims`: their
    /// claims): how many it covered, and what it made of them.
    async fn atom_batch(
        &mut self,
        viewer: &epigraph_db::visibility::Viewer,
        claims: &[Uuid],
        atoms: &[BatchDsEntry],
    ) -> Result<(usize, ds_auto::DsBatch), String> {
        let (mut tx, len) = self.begin_batch(viewer, claims, &[]).await?;
        let batch =
            ds_auto::auto_wire_ds_batch_reporting(&mut tx, viewer, &atoms[..len], self.agent_id)
                .await?;
        // A lost lock conflict is not one atom's: the batch gives way whole,
        // and its locks go with it.
        if let Some((_, cause)) = batch
            .failed
            .iter()
            .find(|(_, cause)| epigraph_db::names_lock_conflict(cause))
        {
            tx.rollback().await;
            return Err(cause.clone());
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok((len, batch))
    }

    async fn wire_edges(
        &mut self,
        viewer: &epigraph_db::visibility::Viewer,
        half: &mut DsHalf,
    ) -> Result<(), String> {
        for (mut open, cyclic) in factor_runs(self.edges) {
            loop {
                let mut wired_any = false;
                let targets: Vec<Uuid> = open.iter().map(|&i| self.edges[i].target_id).collect();
                let mut done = 0_usize;
                while done < open.len() {
                    let mut repeats = 0;
                    let batch = loop {
                        match self
                            .edge_batch(viewer, &targets[done..], &open[done..])
                            .await
                        {
                            Err(e) if gives_way(&e, &mut repeats).await => {}
                            answer => break answer?,
                        }
                    };
                    for (i, state) in batch.states {
                        wired_any |= state == FactorState::Wired;
                        if state == FactorState::Failed {
                            half.failures
                                .push(BeliefWriteFailure::new("edge", self.edges[i].edge_id));
                        }
                        self.states[i] = Some(state);
                    }
                    self.incomplete = batch.incomplete;
                    done += batch.len;
                }
                // On a cycle an edge wired later in the step may be what gives
                // an earlier edge's source its belief; elsewhere the source is
                // settled.
                open.retain(|&i| self.states[i] == Some(FactorState::SourceFactorless));
                if !cyclic || !wired_any || open.is_empty() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// One batch of [`Self::wire_edges`], the first of `open` (`targets`: their
    /// targets).
    async fn edge_batch(
        &mut self,
        viewer: &epigraph_db::visibility::Viewer,
        targets: &[Uuid],
        open: &[usize],
    ) -> Result<EdgeBatch, String> {
        let (mut tx, len) = self.begin_batch(viewer, targets, open).await?;
        let mut batch = EdgeBatch {
            len,
            states: Vec::with_capacity(len),
            incomplete: self.incomplete.clone(),
        };
        for &i in &open[..len] {
            let edge = &self.edges[i];
            if batch.incomplete.contains(&edge.source_id) {
                batch.states.push((i, FactorState::Missing));
                continue;
            }
            let state = match self.wire_edge(viewer, &mut tx, edge).await {
                Ok(Ok(state)) => state,
                Ok(Err(cause)) => {
                    tracing::warn!(
                        edge = %edge.edge_id,
                        target = %edge.target_id,
                        relationship = %edge.relationship,
                        "ingest could not wire an edge's factor: {cause}; it was undone alone"
                    );
                    batch.incomplete.insert(edge.target_id);
                    close_downstream(&mut batch.incomplete, self.edges);
                    FactorState::Failed
                }
                Err(e) => {
                    tx.rollback().await;
                    return Err(e);
                }
            };
            batch.states.push((i, state));
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(batch)
    }

    /// Wire one edge, in a savepoint of its own. The inner error is the
    /// edge's, which was undone alone; the outer one is the batch's: a lost
    /// lock conflict, or a transaction that can no longer be used.
    async fn wire_edge(
        &self,
        viewer: &epigraph_db::visibility::Viewer,
        conn: &mut sqlx::PgConnection,
        e: &PlanEdgeForDs,
    ) -> Result<Result<FactorState, String>, String> {
        use sqlx::Acquire;
        let mut sp = conn.begin().await.map_err(|e| e.to_string())?;
        // `was_created: false`: another walk of the document may have wired
        // the edge since this one's walk committed, so its factor is looked
        // for whoever created it.
        let wired = epigraph_engine::edge_factor::wire_edge_if_epistemic(
            &mut sp,
            viewer,
            false,
            e.edge_id,
            e.source_id,
            &e.source_type,
            e.target_id,
            &e.target_type,
            &e.relationship,
            self.agent_id,
            epigraph_engine::edge_factor::TargetRefold::Immediate,
            None,
        )
        .await;
        let outcome = match wired {
            Ok(wire) => {
                sp.commit().await.map_err(|e| e.to_string())?;
                wire.map(|wire| wire.outcome)
            }
            Err(cause) => {
                sp.rollback().await.map_err(|e| e.to_string())?;
                if epigraph_db::names_lock_conflict(&cause) {
                    return Err(cause);
                }
                return Ok(Err(cause));
            }
        };
        Ok(Ok(match outcome {
            Some(ds_auto::EdgeFactorOutcome::Wired) => FactorState::Wired,
            Some(ds_auto::EdgeFactorOutcome::SourceFactorless) => FactorState::SourceFactorless,
            Some(_) => FactorState::Missing,
            None => {
                let wired = epigraph_db::MassFunctionRepository::exists_for_edge(
                    &mut *conn, viewer, e.edge_id,
                )
                .await
                .map_err(|e| e.to_string())?;
                // Wired on this edge, or on another one that states its fact.
                if wired
                    || EdgeRepository::counted_repeat_locked_conn(&mut *conn, viewer, e.edge_id)
                        .await
                        .map_err(|e| e.to_string())?
                        .is_some()
                {
                    FactorState::Wired
                } else {
                    FactorState::Missing
                }
            }
        }))
    }
}

/// A plan edge the planner emitted as an author's attribution of one of the
/// document's claims (`author_placeholder -asserts-> claim`, resolved by the
/// walk to the author's agent). The walk writes it with the ingest-written
/// marker (`epigraph_db::ingest_written`), naming its write identity, and
/// only when its target is a claim THIS walk persisted (in `id_map`); no
/// other plan edge carries one.
fn is_author_attribution(edge: &epigraph_ingest::common::plan::PlannedEdge) -> bool {
    edge.source_type == "author_placeholder"
        && edge.relationship == "asserts"
        && edge.target_type == "claim"
}

/// The canonical document ingest. Every claim it CREATES is written with
/// `choice`; claims it converges onto keep their own tenancy.
///
/// `choice` is required, with no defaulted wrapper (the claims of a
/// paper an agent ingests go to its team, never silently public). The MCP tools pass what the caller named, and
/// [`epigraph_core::VisibilityChoice::Default`] when it named nothing, which
/// resolves D-V1: the author's default team if still writable, else its
/// human's under the same condition, else its only writable team, else
/// private. The operator `ingest-document` CLI does the same from its
/// `--visibility` / `--group-id` flags. A test harness that needs a public
/// paper passes [`epigraph_core::VisibilityChoice::Public`].
///
/// `choice` scopes the claims AND, since migration 246, the `papers` row
/// (title, DOI, journal) and so every edge onto it (`authored`,
/// `processed_by`, `asserts`), which take the meet with the paper's row. The
/// author agents themselves are still public identity rows: an author's name
/// stays readable whatever `choice` is. See
/// docs/tenancy/papers-tenancy-followup.md.
pub async fn do_ingest_document<H: IngestHost>(
    server: &H,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
) -> Result<IngestDocumentResponse, ServiceError> {
    do_ingest_document_reporting(server, viewer, extraction, auth, choice)
        .await
        .map(|(result, _)| result)
}

/// Where an ingest put the claims it created: what
/// [`do_ingest_document_reporting`] actually resolved and wrote with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestTenancy {
    /// `"team"`, `"private"` or `"public"`.
    pub visibility: &'static str,
    /// The owning group of every claim the ingest created.
    pub owner_group_id: Uuid,
    /// D-V1's note when a default fell back to private.
    pub note: Option<String>,
}

/// [`do_ingest_document`], also returning the [`IngestTenancy`] its new claims
/// were written with, so a synchronous caller (the operator `ingest-document`
/// CLI) can tell its operator where the paper's claims landed. The response
/// itself is unchanged (spec section 3.1).
///
/// # Errors
/// Every error of [`do_ingest_document`].
pub async fn do_ingest_document_reporting<H: IngestHost>(
    server: &H,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
) -> Result<(IngestDocumentResponse, IngestTenancy), ServiceError> {
    ingest_document_walk_reporting(server, viewer, extraction, auth, choice, None, None, false)
        .await
}

/// [`do_ingest_document`] for an ingest that follows the ingest workflow
/// `workflow_id` (a `workflows` row id the ingesting agent may read), which
/// the paper's ingest entry records (backlog b7354adc). A `workflow_id` the
/// agent may not read is refused before anything is written.
///
/// # Errors
/// Every error of [`do_ingest_document`], and `invalid_params` for an
/// unreadable `workflow_id`.
pub async fn do_ingest_document_in_workflow<H: IngestHost>(
    server: &H,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    workflow_id: Uuid,
) -> Result<IngestDocumentResponse, ServiceError> {
    ingest_document_walk(
        server,
        viewer,
        extraction,
        auth,
        choice,
        None,
        Some(workflow_id),
        false,
    )
    .await
}

/// The handlers' walk: [`do_ingest_document`], inserting a NEW group copy of
/// the paper under `group_copy_id` (the detached handlers pass the random id
/// [`PaperRepository::planned`] chose and the queued answer announced; a
/// public row's id is derived from its key either way), and recording
/// `workflow_id` on the paper's ingest entry. `strict` is the caller's
/// `refuse_other_scope_copy`.
#[allow(clippy::too_many_arguments)]
pub async fn ingest_document_walk<H: IngestHost>(
    server: &H,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    group_copy_id: Option<Uuid>,
    workflow_id: Option<Uuid>,
    strict: bool,
) -> Result<IngestDocumentResponse, ServiceError> {
    ingest_document_walk_reporting(
        server,
        viewer,
        extraction,
        auth,
        choice,
        group_copy_id,
        workflow_id,
        strict,
    )
    .await
    .map(|(result, _)| result)
}

/// The full walk, behind [`do_ingest_document_reporting`] and
/// [`ingest_document_walk`]: `group_copy_id` is the id a NEW group copy of the
/// paper is inserted under (`None`: a fresh random one), and `workflow_id`
/// the ingest workflow recorded on the paper's ingest entry.
#[allow(clippy::too_many_arguments)]
async fn ingest_document_walk_reporting<H: IngestHost>(
    server: &H,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    group_copy_id: Option<Uuid>,
    workflow_id: Option<Uuid>,
    strict: bool,
) -> Result<(IngestDocumentResponse, IngestTenancy), ServiceError> {
    let walk = walk_document_and_embed(
        server,
        viewer,
        extraction,
        auth,
        choice,
        group_copy_id,
        workflow_id,
        IngestLevels::Full,
        strict,
    )
    .await?;
    let tenancy = IngestTenancy {
        visibility: walk.resolution.label(),
        owner_group_id: walk.decl.owner_group_bind().ok_or_else(|| {
            crate::errors::internal_error_text(
                "ingest_document: the claims' owner group did not resolve",
            )
        })?,
        note: walk.resolution.note(),
    };
    let result = IngestDocumentResponse {
        paper_id: walk.paper_id.to_string(),
        paper_title: walk.stored_title,
        synthesized_key: is_synthetic_key(&walk.doi),
        doi: walk.doi,
        authors: walk.author_responses,
        ingested_by: walk.agent_id.to_string(),
        claims_ingested: walk.claims_written - walk.claims_converged,
        claims_embedding_queued: walk.embeds_queued,
        claims_embedded: walk.embeds_queued,
        claims_skipped_dedup: walk.claims_converged,
        relationships_created: walk.relationships_created,
        claims_ds_wired: walk.claims_ds_wired,
        ds_frame_id: walk.ds_frame_id,
        claims_missing_bba: walk.claims_missing_bba,
        atom_bbas_backfilled: walk.atom_bbas_backfilled,
        edges_missing_factor: walk.edges_missing_factor,
        belief_write_failures: walk.belief_write_failures,
        belief_wiring_stopped: walk.belief_wiring_stopped,
        edges_outdated_factor: walk.edges_outdated_factor,
        converged_atoms_retired: walk.converged_atoms_retired,
        converged_claims_unlabelled: walk.converged_unlabelled,
        converged_claims_caller_labels_withheld: walk.caller_labels_withheld,
        already_ingested: walk.claims_written == walk.claims_converged && walk.claims_converged > 0,
        source_digest_mismatch: walk.source_digest_mismatch,
        source_digest_not_recorded: walk.source_digest_not_recorded,
        refused_root_attach: walk.refused_root_attach,
        waiting_candidates: walk.waiting_candidates,
        refused_source_links: walk.refused_source_links,
        other_scope_copies: walk.other_scope_copies,
        other_scope_warning: walk.other_scope_warning,
    };
    Ok((result, tenancy))
}

/// Which levels of a document's ingest plan a walk writes (backlog 3716a30b):
/// the one document walker ([`walk_document`]) serves the full ingests
/// (`ingest_document`, `ingest_document_inline`, the operator CLI) and the
/// spine ingest (`ingest_document_spine`) through this filter, so the two can
/// no longer drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestLevels {
    /// Every level, thesis to atoms; the DS half (atom BBAs and the plan
    /// edges' factors) is wired after the walk commits.
    Full,
    /// Thesis, sections and paragraphs (levels 0–2) only. Atoms and every plan
    /// edge that touches one are skipped, their content-hash locks are not
    /// taken, and there is no DS half (it wires atoms and their edges).
    Spine,
}

impl IngestLevels {
    /// The tool name the walk records: on its transaction stamp, in the
    /// ingest-written marker of every edge it writes, in each ingest record
    /// and `processed_by` stamp, and in its logs.
    const fn tool_name(self) -> &'static str {
        match self {
            Self::Full => "ingest_document",
            Self::Spine => "ingest_document_spine",
        }
    }

    /// Whether the walk writes claims of plan `level`.
    const fn includes(self, level: u8) -> bool {
        match self {
            Self::Full => true,
            Self::Spine => level < 3,
        }
    }
}

/// [`walk_document`] on the host's [`Ctx`], then its last step: detach the
/// embeddings of the claims it created, on the host's embedder, so the
/// response returns right after the commit (all its writes are done). The
/// response reports the number QUEUED (0 when the host has no embedding
/// provider), never a number stored: nothing has been stored when it is built.
/// The task logs stored against queued.
#[allow(clippy::too_many_arguments)]
async fn walk_document_and_embed(
    server: &impl IngestHost,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    group_copy_id: Option<Uuid>,
    workflow_id: Option<Uuid>,
    levels: IngestLevels,
    refuse_other_scope: bool,
) -> Result<DocumentWalk, ServiceError> {
    let mut walk = walk_document(
        server.ctx(),
        viewer,
        extraction,
        auth,
        choice,
        group_copy_id,
        workflow_id,
        levels,
        refuse_other_scope,
    )
    .await?;
    let embed_queue = std::mem::take(&mut walk.embed_queue);
    walk.embeds_queued = spawn_ingest_embeds(
        server,
        walk.agent_id,
        walk.resolution.grant().cloned(),
        embed_queue,
        levels.tool_name(),
    );
    Ok(walk)
}

/// What one [`walk_document`] run did, for the response its caller builds.
struct DocumentWalk {
    paper_id: Uuid,
    /// The document's readable rows in other scopes, and their warning.
    other_scope_copies: Vec<DocumentCopy>,
    other_scope_warning: Option<String>,
    stored_title: Option<String>,
    doi: String,
    author_responses: Vec<IngestAuthorReport>,
    agent_id: Uuid,
    resolution: epigraph_db::ChoiceResolution,
    decl: epigraph_core::TenancyDecl,
    /// Claims the walk wrote or converged on, at the levels it walks.
    claims_written: usize,
    /// Of those, the ones it converged on (they already existed).
    claims_converged: usize,
    paragraphs_new: usize,
    paragraphs_converged: usize,
    /// Paths (`sections[i].paragraphs[j]`) of the paragraphs it created.
    new_paragraph_paths: Vec<String>,
    relationships_created: usize,
    converged_unlabelled: usize,
    caller_labels_withheld: usize,
    embeds_queued: usize,
    /// The claims to embed after the commit, `(id, content)`: queued on the
    /// host by [`walk_document_and_embed`], which sets `embeds_queued`.
    embed_queue: Vec<(Uuid, String)>,
    claims_ds_wired: Option<usize>,
    ds_frame_id: Option<String>,
    /// Atoms queued for a BBA that have none after the DS half; `None` for a
    /// spine walk, which has no DS half.
    claims_missing_bba: Option<usize>,
    /// Converged atoms that had no BBA and were queued for one.
    atom_bbas_backfilled: usize,
    /// Edges that needed a DS factor and have none after the DS half; `None`
    /// for a spine walk, which has no DS half.
    edges_missing_factor: Option<usize>,
    /// See `IngestDocumentResponse::belief_write_failures`.
    belief_write_failures: Vec<BeliefWriteFailure>,
    /// See `IngestDocumentResponse::belief_wiring_stopped`.
    belief_wiring_stopped: Option<&'static str>,
    /// See `IngestDocumentResponse::edges_outdated_factor`.
    edges_outdated_factor: usize,
    /// Atoms it converged on that are retired claims ([`count_retired`]).
    converged_atoms_retired: usize,
    /// The paper already recorded another source digest
    /// ([`record_source_digest`]).
    source_digest_mismatch: Option<SourceDigestMismatch>,
    /// The paper has no source digest and this walk may not give it one.
    source_digest_not_recorded: bool,
    /// Plan `decomposes_to` edges the database refused and the walk skipped
    /// ([`write_claim_link`]).
    refused_root_attach: Vec<RefusedRootAttach>,
    /// See `IngestDocumentResponse::waiting_candidates`.
    waiting_candidates: Vec<WaitingCandidate>,
    /// Plan links from another group's public claim, refused and skipped
    /// ([`write_claim_link`]).
    refused_source_links: Vec<RefusedSourceLink>,
}

/// The BLAKE3 (plain, unkeyed, lowercase hex) of a Tier-1 extraction's exact
/// UTF-8 `source_text`: what `papers.source_digest` records (migration 377).
/// `None` for a Tier-2 extraction (no `source_text`) and for a chunked one
/// (`source.metadata.chapter_index`): many chunks share one paper row, and a
/// chunk's text is not the document's, so recording the first chunk's would
/// make every later chunk read as a different source.
fn source_digest_of(extraction: &DocumentExtraction) -> Option<String> {
    // The same test as `effective_pipeline_version`'s per-chapter stamp.
    if extraction
        .source
        .metadata
        .get("chapter_index")
        .and_then(serde_json::Value::as_u64)
        .is_some()
    {
        return None;
    }
    extraction
        .source_text
        .as_deref()
        .map(|text| blake3::hash(text.as_bytes()).to_hex().to_string())
}

/// Record a Tier-1 ingest's [`source_digest_of`] on its paper row, on the
/// walk's transaction, when the row has none
/// (`PaperRepository::set_source_digest_if_null`) and the author writes its
/// owner group. A row that already records
/// ANOTHER digest keeps it (set once) and the ingest goes on: the answer is
/// the mismatch, for the response, and a WARN for the detached walk whose
/// response nobody reads. The flag beside it says that the row has no digest
/// and, belonging to a group the author does not write, got none.
async fn record_source_digest(
    conn: &mut sqlx::PgConnection,
    extraction: &DocumentExtraction,
    paper_id: Uuid,
    tool_name: &str,
) -> Result<(Option<SourceDigestMismatch>, bool), ServiceError> {
    let Some(computed) = source_digest_of(extraction) else {
        return Ok((None, false));
    };
    match PaperRepository::set_source_digest_if_null(conn, paper_id, &computed)
        .await
        .map_err(internal_error)?
    {
        epigraph_db::repos::SourceDigestSet::Set
        | epigraph_db::repos::SourceDigestSet::Unchanged => Ok((None, false)),
        epigraph_db::repos::SourceDigestSet::NotWritable => {
            tracing::info!(
                paper = %paper_id,
                "{tool_name}: the paper records no source digest and belongs to another group; \
                 none is recorded"
            );
            Ok((None, true))
        }
        epigraph_db::repos::SourceDigestSet::Mismatch { stored } => {
            tracing::warn!(
                paper = %paper_id,
                stored = %stored,
                computed = %computed,
                "{tool_name}: the paper records another source digest; it keeps the first, \
                 and this ingest's text is not the one its digest commits to"
            );
            Ok((Some(SourceDigestMismatch { stored, computed }), false))
        }
    }
}

/// What [`PaperRepository::get_or_create_stored`] is given for the document.
#[derive(Clone, Copy)]
struct PaperRow<'a> {
    doi: &'a str,
    title: &'a str,
    journal: Option<&'a str>,
    decl: epigraph_core::TenancyDecl,
    group_copy_id: Option<Uuid>,
}

/// How often [`hold_authors_and_paper_row`] looks again. Each time, another
/// ingest or a merge committed between two statements of this one.
const AUTHOR_LOCK_TRIES: usize = 5;

/// The document's row, got or created and locked, in a transaction that holds
/// the locks against a merge of every public author it may credit
/// ([`super::authors::author_merge_locks`]). Those come first, so an ingest
/// waits for a merge while it keeps nobody waiting ("The order of all locks" on
/// `ClaimRepository::lock_content_hash_agent`).
///
/// Which authors the document lists is final only under its row's lock. When
/// that shows one that is not held yet, the savepoint gives the row and the
/// locks back, and all of them are taken again in one go: a lock taken late
/// would be out of order.
///
/// # Errors
/// [`epigraph_db::lock_conflict_refusal`] when the authors kept changing, or
/// another writer kept a lock too long; a fault if a statement fails.
async fn hold_authors_and_paper_row(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    author_scope: Option<Uuid>,
    authors: &[epigraph_ingest::common::schema::AuthorEntry],
    own_row: Option<Uuid>,
    tool_name: &'static str,
    row: PaperRow<'_>,
) -> Result<epigraph_db::repos::paper::StoredPaper, ServiceError> {
    use sqlx::Acquire;
    let mut held =
        super::authors::author_merge_locks(conn, viewer, author_scope, authors, own_row).await?;
    for _ in 0..AUTHOR_LOCK_TRIES {
        let mut sp = conn.begin().await.map_err(internal_error)?;
        let identities: Vec<String> = held.iter().cloned().collect();
        epigraph_db::IngestAuthorRepository::hold_identities_conn(&mut sp, &identities)
            .await
            .map_err(internal_error)?;
        let paper = PaperRepository::get_or_create_stored(
            &mut sp,
            row.doi,
            Some(row.title),
            row.journal,
            row.decl,
            row.group_copy_id,
        )
        .await
        .map_err(internal_error)?;
        let now = super::authors::author_merge_locks(
            &mut sp,
            viewer,
            author_scope,
            authors,
            Some(paper.id),
        )
        .await?;
        if now.is_subset(&held) {
            sp.commit().await.map_err(internal_error)?;
            return Ok(paper);
        }
        sp.rollback().await.map_err(internal_error)?;
        held.extend(now);
    }
    tracing::warn!("{tool_name}: the document's authors kept changing; the ingest gives way");
    Err(internal_error(epigraph_db::lock_conflict_refusal()))
}

/// The document walk, at `levels`. `group_copy_id` is the id a NEW group copy
/// of the paper is inserted under (`None`: a fresh random one); `workflow_id`
/// is the ingest workflow the paper's ingest entry records (`None`: none).
/// `refuse_other_scope` is the caller's `refuse_other_scope_copy`.
// Nine arguments: the two optional ids and the flag are independent inputs of
// one walk, and every caller is in this file.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn walk_document(
    server: &Ctx,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    group_copy_id: Option<Uuid>,
    workflow_id: Option<Uuid>,
    levels: IngestLevels,
    refuse_other_scope: bool,
) -> Result<DocumentWalk, ServiceError> {
    let tool_name = levels.tool_name();
    // D9 writer-side verbatim re-verification: when the extraction carries
    // `source_text`, every span-backed paragraph's stored `text` must equal the
    // bytes its span points at. Fail closed before any DB write so paraphrase
    // drift can never reach a verbatim_v2 node. No-op for Tier 2 (no source_text).
    epigraph_ingest::document::structure::verify_extraction_verbatim(extraction)
        .map_err(|e| invalid_params(format!("verbatim guard failed: {e}")))?;

    // Declared-axis guard (issue #222): reject a malformed axis before any DB
    // write. Fail closed — silently degrading to the binary frame would record a
    // belief about TRUE for a claim the caller placed on a labeled hypothesis.
    epigraph_ingest::document::axis::validate_axes(extraction)
        .map_err(|e| invalid_params(format!("axis declaration invalid: {e}")))?;
    refuse_lineage_relationships(extraction)?;
    refuse_corroborated_relationships(extraction)?;
    refuse_wrong_typed_relationships(extraction)?;
    refuse_unresolved_relationship_paths(extraction, levels)?;
    refuse_bad_author_ids(extraction)?;
    refuse_out_of_range_confidences(extraction)?;

    // Author = the request's principal (batch H-b, D1); signer = this server's
    // key, recorded on evidence as its `signer_id` (see `Evidence::agent_id`).
    let author = server.write_identity(auth, viewer).await?;
    let agent_id = author.agent_id();
    let agent_id_typed = AgentId::from_uuid(agent_id);
    let signer_typed = AgentId::from_uuid(server.signer_agent_id().await?);
    let pub_key = server.signer.public_key();
    // Every edge the walk INSERTS (authored, asserts, a created claim's
    // AUTHORED, the plan's relationships, processed_by) is attested at INSERT
    // by this server's key; a dedup hit returns the existing edge
    // unchanged.
    let edge_key = Some(server.edge_signing_key().await?);

    let paper_title = extraction.source.title.clone();
    let doi = resolve_doi(extraction);
    let pipeline_version = effective_pipeline_version(extraction);
    // Attached to every claim this paper asserts so `query_claims_by_label`
    // and `recompute_beliefs(labels=[...])` can address a paper's full claim
    // set (backlog c9d12a95: neither could ever find it before the `doi:`
    // label existed), followed by the caller's own `extraction.labels`
    // (backlog b6b5ac28: they were silently dropped before).
    // Validated ONCE, here, before the paper node or any claim is written.
    // `doi` and the caller labels come from the extraction, and the per-claim
    // `update_labels` call that applies them runs INSIDE the plan walk — so a
    // `$` in either would fail the ingest partway through, with the paper row
    // and some claims already landed. Refusing up front keeps the "reject and
    // write nothing" contract the rest of this branch establishes.
    let claim_labels = ingest_claim_labels(extraction, &doi)?;

    // (Pipeline-version gate removed: deterministic node ids handle idempotency
    //  so re-ingesting an abstract then the full paper is safe — structural nodes
    //  by document-scoped id, atoms by content hash.
    //  Use ingest_document_spine → ingest_document_inline for the two-phase
    //  flow that avoids redundant LLM atomization.)
    // ── 1. ONE transaction for the whole walk, stamped from the INGESTING agent ──
    //
    // Every claim below is authored by the write identity and owned by `decl`
    // (that agent's personal group, or its operator's when it is
    // operator-linked; see `IngestTx::owner_decl`), so that agent's viewer is the one
    // migration 077's `WITH CHECK` asks about — the sibling-tool identity, which
    // here IS the row's author (contrast the workflow executor, which authors as
    // its own system agent).
    //
    // Before this, every statement in the walk ran on `server.pool`: on a
    // cleanly-migrated schema the first claim INSERT was refused, AFTER the
    // author agents and their `authored` edges had already committed — and
    // because this runs in a DETACHED task, the caller had been told "queued"
    // and nobody saw the refusal. Now the walk lands whole or leaves nothing,
    // and a retry converges: document-scoped nodes are `ON CONFLICT (id)` on a
    // deterministic id, atoms dedupe on `content_hash`, edges on the triple, and
    // the fresh-UUID trace/evidence rows are written only for a claim that was
    // new in THIS transaction, so a rolled-back attempt leaves none behind.
    //
    // The `papers` row is written HERE, on this transaction, with the claims'
    // declaration (migration 246): a `team` or `private` ingest's paper is
    // that group's, like its claims. Nothing writes it before the walk, on any
    // path (backlog b995f117): a walk that fails leaves no `papers` row with 0
    // claims behind, which `query_paper` would report as a document.
    //
    // Tenancy declaration (PR-16), hoisted above the paper and the claim loop
    // -- see `persist_planned_claim`'s `decl` parameter for why. `TenancyDecl`
    // is `Copy`, so passing it per iteration costs nothing.
    //
    // On the STAMPED transaction, and through a helper that never mints:
    // `IngestTx::owner_decl`. The earlier comment here said "an author with no
    // live writable group was already refused by `begin_author_stamped_tx`" —
    // true, and the wrong discriminator: an author live in a TEAM group but
    // revoked in its personal one passed that check, and
    // `default_decl_for_author`'s mint path then revived the revoked admin
    // membership inside this transaction. See `owner_decl`.
    let resolution = resolve_ingest_visibility(server, author.agent_id(), choice).await?;
    let mut tx = begin_ingest_tx(server, author, tool_name, resolution.grant()).await?;
    let decl = tx.owner_decl(agent_id, tool_name, &resolution).await?;
    // The ingest workflow, on the walk's own stamped transaction, before any
    // write: a workflow the ingesting agent may not read is refused here,
    // with nothing written (the handlers already refused it in the request;
    // this covers every other caller of the walk).
    if let Some(workflow_id) = workflow_id {
        let readable = epigraph_db::WorkflowRepository::exists(&mut *tx, workflow_id)
            .await
            .map_err(internal_error)?;
        if !readable {
            return Err(unreadable_workflow(workflow_id));
        }
    }
    // The document's readable rows in OTHER scopes (backlog 1b1e16a5), read
    // as the caller before the paper row is written: this ingest writes only
    // its own scope's row, so a reader of the key may be shown another copy.
    // Warned on every path; refused, with nothing written, only when the
    // caller opted in AND this ingest would create its scope's row.
    let own_row = PaperRepository::find_in_scope(&mut *tx, &doi, decl)
        .await
        .map_err(internal_error)?;
    let other_scope_copies = other_scope_copies_on(&mut tx, viewer, &doi, own_row).await?;
    if refuse_other_scope {
        refuse_other_scope_copy(&doi, &other_scope_copies, own_row.is_none())?;
    }
    let other_scope_warning = other_scope_copy_warning(&doi, &other_scope_copies);
    // The authors this walk credits, before the paper row: the locks on them
    // come first.
    // Defensive backstop (backlog a55aac45): hierarchical extraction sometimes
    // drops `source.authors` (empty array), so a paper would be recorded with no
    // real authors. When the structured list has no real author (empty or
    // placeholder-only), fall back to parsing the author byline out of the raw
    // `source_text` body (Tier 1 only; Tier 2 has no `source_text` and silently
    // no-ops). The parser is conservative and
    // returns empty when unsure — it never fabricates a placeholder author, so
    // the empty-fallback case preserves the pre-existing behavior exactly.
    //
    // Gated on `source_type` Paper/Textbook: only those follow the
    // title→authors→abstract convention the byline parser assumes. Reports,
    // legal, transcripts etc. put institution/label lines where a byline would
    // be, so running the parser there is pure false-positive downside.
    let byline_eligible = matches!(
        extraction.source.source_type,
        epigraph_ingest::document::schema::SourceType::Paper
            | epigraph_ingest::document::schema::SourceType::Textbook
    );
    // "No real author" covers an empty list AND a list of only placeholder
    // names ("Authors Not Specified", "Unknown", ...): either way the byline
    // backstop gets its chance (backlog a55aac45, arXiv:2606.16707).
    //
    // Index alignment with the planner's `author_placeholder` edges (keyed by
    // `author_index` into `author_agent_map`):
    // - structured list in use: the planner and the loop below skip the SAME
    //   original indices (`AuthorEntry::is_placeholder`), so every planned
    //   `asserts` edge maps to a real author's agent;
    // - byline fallback in use: every structured entry was a placeholder, so the
    //   planner emitted NO `author_placeholder` edges; the fallback's indices are
    //   never looked up for `asserts`, and byline authors get `authored → paper`
    //   only — the same as the empty-list fallback.
    let has_real_author = extraction
        .source
        .authors
        .iter()
        .any(|a| !a.is_placeholder());
    let parsed_fallback;
    let authors: &[epigraph_ingest::common::schema::AuthorEntry] = if !has_real_author
        && byline_eligible
    {
        parsed_fallback = extraction
            .source_text
            .as_deref()
            .map(epigraph_ingest::document::byline::parse_byline_authors)
            .unwrap_or_default();
        if parsed_fallback.is_empty() {
            tracing::warn!(
                "{tool_name}: source.authors empty or placeholder-only and no byline recovered from body; paper will have no author agents"
            );
        } else {
            tracing::info!(
                count = parsed_fallback.len(),
                "{tool_name}: source.authors empty or placeholder-only; recovered authors from body byline fallback"
            );
        }
        &parsed_fallback
    } else {
        &extraction.source.authors
    };
    let author_scope = super::authors::author_scope(decl)?;
    // ── 2. Get-or-create the paper node, in the declared scope ──
    let paper = hold_authors_and_paper_row(
        &mut tx,
        viewer,
        author_scope,
        authors,
        own_row,
        tool_name,
        PaperRow {
            doi: &doi,
            title: &paper_title,
            journal: extraction.source.journal.as_deref(),
            decl,
            group_copy_id,
        },
    )
    .await?;
    let paper_id = paper.id;
    // The source digest (migration 377), on this transaction, so a walk that
    // fails records none.
    let (source_digest_mismatch, source_digest_not_recorded) =
        record_source_digest(&mut tx, extraction, paper_id, tool_name).await?;
    // The title the row HOLDS, for the response only (backlog 288801f8): the
    // upsert is fill-only, so a re-ingest under another title keeps the stored
    // one. Evidence text and provenance keep the extraction's. `None`: the row
    // has no title and belongs to a group the author does not write.
    let stored_title = paper.title;
    // The source's recorded licence decides whether evidence may keep the
    // verbatim passage (backlog 8709d128). Read once, from the row, never
    // from the extraction.
    let licence = PaperRepository::licence(&mut *tx, paper_id)
        .await
        .map_err(internal_error)?;
    // The plan, with ids derived for the scope `decl` owns (backlog 8f56a641):
    // built only now, once the scope and this scope's paper row are known.
    let (plan, adopted) = ingest_plan_for_scope(&mut tx, extraction, decl, &doi, paper_id).await?;

    // The planned claims at levels this walk does not write (a spine walk's
    // atoms): skipped, with every plan edge that touches one. Empty for a
    // full walk.
    let skipped_ids: HashSet<Uuid> = plan
        .claims
        .iter()
        .filter(|c| !levels.includes(c.level))
        .map(|c| c.id)
        .collect();

    // Map para planned ID → document path e.g. "sections[0].paragraphs[1]".
    // Builder iterates sections/paragraphs in extraction order so zipping is safe.
    let para_id_to_path: HashMap<Uuid, String> = {
        let mut map = HashMap::new();
        let mut level2_iter = plan.claims.iter().filter(|c| c.level == 2);
        for (si, section) in extraction.sections.iter().enumerate() {
            for (pi, _para) in section.paragraphs.iter().enumerate() {
                if let Some(pc) = level2_iter.next() {
                    map.insert(pc.id, format!("sections[{si}].paragraphs[{pi}]"));
                }
            }
        }
        map
    };

    // ── 3. Ensure author agents + agent --authored--> paper ──
    // An author with an `agent_id` IS that existing agent (backlog 94cc12db).
    // Every other author is matched on ORCID, or known by name only: the node
    // the ingest itself recorded for that ORCID or name, the same across
    // papers, which is how co-authorship lights up in the graph; a team or private
    // ingest uses its owning group's own node for the name instead, so the
    // name is never a world-readable row (migration 405) — and is never
    // attached to another agent that merely shares the name (those are
    // reported as `candidates`; see `tools::ingest_authors`). Affiliations and roles are
    // not yet first-class on Agent and remain in the extraction JSON
    // pending an AgentRepository properties surface.
    let mut author_responses = Vec::new();
    let mut author_agent_map: HashMap<usize, Uuid> = HashMap::new();
    // Explicit `agent_id`s, the name-derived default, migration 148's
    // system-identity skips and the per-author report: `tools::ingest_authors`.
    let resolved = super::authors::resolve_document_authors(
        &mut tx,
        viewer,
        author_scope,
        authors,
        agent_id,
        paper_id,
        tool_name,
    )
    .await?;
    // The document's authors as THIS walk resolved them, in the extraction's
    // order: written into every ingest record, and on the record of a claim
    // this walk creates, the claim's primary authors (`ClaimIngestRecord::
    // authors`), fixed at creation whatever a later ingest adds.
    // An author kept only because the document already lists it is not one of
    // them: this ingest gives it nothing.
    let mut recorded_authors: Vec<(usize, Uuid)> = resolved
        .iter()
        .filter(|r| r.credited)
        .map(|r| (r.idx, r.agent_id))
        .collect();
    recorded_authors.sort_by_key(|(idx, _)| *idx);
    let recorded_authors: Vec<Uuid> = recorded_authors.into_iter().map(|(_, a)| a).collect();
    for r in resolved {
        let author = &authors[r.idx];
        if r.credited {
            let authored = super::authors::authored_edge_properties(&r, author, agent_id);
            let (_row, was_created) = epigraph_db::create_ingest_author_edge_if_absent_conn(
                &mut tx,
                edge_key,
                tool_name,
                agent_id,
                r.agent_id,
                paper_id,
                Some(authored.clone()),
                r.record.as_ref(),
            )
            .await
            .map_err(internal_error)?;
            // An operator replacement by an author who already had an
            // `authored` edge here: that edge is signed and was not written
            // now, so it does not say whom the author replaced. The
            // replacement gets a signed record of its own (backlog 4b7c8b12),
            // or, beside a row no ingest marked, this ingest's own marked
            // `authored` row.
            if let (false, Some(replaced)) = (was_created, r.replaced_author()) {
                epigraph_db::record_author_replacement_signed_conn(
                    &mut tx,
                    edge_key,
                    tool_name,
                    agent_id,
                    paper_id,
                    r.agent_id,
                    replaced,
                    authored,
                    r.record.as_ref(),
                )
                .await
                .map_err(internal_error)?;
            }
        }
        // The plan's per-claim `asserts` edges come from this map: an author
        // the ingester does not speak for is not in it, so it gets `authored`
        // only (`tools::ingest_authors`, the explicit-author rule).
        if r.asserts {
            author_agent_map.insert(r.idx, r.agent_id);
        }
        author_responses.push(r.report);
    }

    // ── 4. Walk planned claims: dedup → claim/trace/evidence/embed ──
    let source_url = if doi.starts_with("10.") {
        format!("https://doi.org/{doi}")
    } else {
        format!("doi:{doi}")
    };

    let mut claim_ids: Vec<String> = Vec::new();
    let mut id_map: HashMap<Uuid, Uuid> = HashMap::new();
    let mut embed_queue: Vec<(Uuid, String)> = Vec::new();
    let mut dedup_count = 0_usize;
    let mut para_new_count = 0_usize;
    let mut para_dedup_count = 0_usize;
    let mut new_paragraph_paths: Vec<String> = Vec::new();
    // Every claim the walk resolved to, to be labelled at its end (step 5d).
    let mut converged: Vec<Uuid> = Vec::new();
    let mut converged_unlabelled = 0_usize;
    let mut caller_labels_withheld = 0_usize;
    let mut ds_entries: Vec<BatchDsEntry> = Vec::new();
    // Level-3 atoms the walk converged on whose BBA it may repair
    // ([`atoms_missing_a_bba`]).
    let mut converged_atoms: Vec<ConvergedAtom> = Vec::new();
    let mut converged_atom_ids: Vec<Uuid> = Vec::new();

    // `decl` was resolved above, before the paper row (see there).
    // Every NEW claim's dedup lock (the text's for a public declaration, else
    // the `(content_hash, agent)` pair's), taken here at once and in key order,
    // before the walk takes any claim row lock (its label merges, step 5d).
    // Taken one claim at a time in document order instead, they could deadlock
    // (40P01) against another multi-pair writer meeting the same new claims in
    // another order, or against a consolidation that holds one of them while it
    // waits on a row this walk already locked (backlog 5b587ae8; see
    // `ClaimRepository::lock_content_hash_agent`, "Deadlocks and lock-table
    // use"). The locks are the ones `persist_planned_claim`'s creates would
    // take on a miss: for an atom resolved by its text, on the hash of that
    // text; for a claim written by id, on the digest the plan stores with it.
    // Only for the claims this walk writes: a spine walk writes no atom and
    // takes none of their locks. For a non-public document with many new
    // claims, one lock on the agent stands in for its pairs ("Two levels"
    // there); a public one holds a lock per text. Either first takes its share
    // of the lock table and is refused when others leave too little ("Bulk
    // slots" there); nothing is kept then, and the caller sends it again.
    let new_claims: Vec<(Option<Uuid>, Vec<u8>, Uuid)> = plan
        .claims
        .iter()
        .filter(|planned| levels.includes(planned.level))
        .map(|planned| {
            if writes_by_id(planned, &adopted) {
                (Some(planned.id), planned.content_hash.to_vec(), agent_id)
            } else {
                let hash = ContentHasher::hash(planned.content.as_bytes());
                (None, hash.to_vec(), agent_id)
            }
        })
        .collect();
    ClaimRepository::lock_new_claims(&mut tx, &new_claims, decl)
        .await
        .map_err(internal_error)?;
    // The claims this walk resolved to rather than created.
    let mut converged_ids: Vec<Uuid> = Vec::new();
    for planned in &plan.claims {
        if !levels.includes(planned.level) {
            continue;
        }
        // Range-checked before the walk (`refuse_out_of_range_confidences`).
        let confidence = planned.confidence;
        let methodology = methodology_from_planned(planned);
        let weight = methodology.weight_modifier();
        let raw_truth = (confidence * weight).clamp(0.01, 0.99);

        let mut claim = Claim::new(
            planned.content.clone(),
            agent_id_typed,
            pub_key,
            TruthValue::clamped(raw_truth),
        );
        // Override generated id with the planner's deterministic UUID.
        claim.id = ClaimId::from_uuid(planned.id);
        // Bind the PLANNER's hash, not `hash(content)`: for document-scoped
        // nodes it folds in the artifact seed (see `ids::compound_content_hash`).
        claim.content_hash = planned.content_hash;
        claim.signature = Some(
            server
                .signer
                .sign_entity(epigraph_crypto::SignedEntity::Claim, &claim.content_hash),
        );

        let (persisted_id, resolved_to_existing, known_author) = persist_planned_claim(
            &mut tx,
            &claim,
            planned,
            agent_id,
            signer_typed.as_uuid(),
            TruthValue::clamped(raw_truth),
            decl,
            &adopted,
            paper_id,
        )
        .await?;
        // An atom shared across papers (convergence) picks up every paper's
        // label too, at the end of the walk (step 5d).
        if resolved_to_existing {
            converged.push(persisted_id);
        } else {
            ClaimRepository::update_labels_conn(&mut tx, persisted_id, &claim_labels, &[])
                .await
                .map_err(internal_error)?;
        }
        if resolved_to_existing {
            let (_row, _was_created) = epigraph_db::create_ingest_written_edge_if_absent_conn(
                &mut tx,
                edge_key,
                tool_name,
                agent_id,
                paper_id,
                "paper",
                persisted_id,
                "claim",
                "asserts",
                Some(planned.properties.clone()),
            )
            .await
            .map_err(internal_error)?;
            // The ingest record: this walk converged on an existing claim.
            epigraph_db::ClaimIngestRepository::record_signed_conn(
                &mut tx,
                edge_key,
                paper_id,
                persisted_id,
                agent_id,
                false,
                &recorded_authors,
                tool_name,
                &pipeline_version,
            )
            .await
            .map_err(internal_error)?;
            id_map.insert(planned.id, persisted_id);
            claim_ids.push(persisted_id.to_string());
            converged_ids.push(persisted_id);
            dedup_count += 1;
            if planned.level == 2 {
                para_dedup_count += 1;
            }
            if planned.level == 3 {
                converged_atom_ids.push(persisted_id);
            }
            // An atom this agent wrote earlier may have lost its BBA with an
            // earlier walk's DS half; it is checked after the loop
            // ([`atoms_missing_a_bba`]). An atom found by content hash reports
            // its author here, and one another agent authored is never given
            // one. A row found by id (`writes_by_id`: a scope-derived atom, or
            // one `adopt_recorded_ids` re-used, which may be another agent's
            // PUBLIC row) reports no author: it is queued as unverified, and
            // the check after the loop reads its author and scope.
            if planned.level == 3 && known_author.is_none_or(|a| a == agent_id) {
                converged_atoms.push(ConvergedAtom {
                    // The entry a new atom gets below, so the repaired BBA is
                    // the one the first ingest would have stored.
                    entry: BatchDsEntry::ingest_atom(
                        persisted_id,
                        confidence,
                        weight,
                        planned.evidence_type.clone(),
                        planned.axis.clone(),
                    ),
                    author_verified: known_author.is_some(),
                });
            }
            continue;
        }
        // The row may hold another id than the planned one (see
        // `persist_planned_claim`); its trace and evidence belong to the row.
        claim.id = ClaimId::from_uuid(persisted_id);

        // Persist hierarchy metadata (level, section, source_type, generality)
        // from the ingest plan onto the new claim's `properties` column.
        ClaimRepository::set_properties_conn(
            &mut tx,
            ClaimId::from_uuid(persisted_id),
            planned.properties.clone(),
        )
        .await
        .map_err(internal_error)?;

        // New claim: write the supporting evidence and reasoning trace.
        let formatted_evidence =
            literature_evidence_body(&paper_title, &doi, planned, licence.as_deref());
        let evidence_hash = ContentHasher::hash(formatted_evidence.as_bytes());
        let mut evidence = Evidence::new(
            signer_typed,
            pub_key,
            evidence_hash,
            EvidenceType::Literature {
                doi: doi.clone(),
                extraction_target: format!("level_{}", planned.level),
                page_range: None,
            },
            Some(formatted_evidence),
            claim.id,
        );
        evidence.signature = Some(
            server
                .signer
                .sign_entity(epigraph_crypto::SignedEntity::Evidence, &evidence_hash),
        );

        let trace = ReasoningTrace::new(
            agent_id_typed,
            pub_key,
            methodology,
            vec![TraceInput::Evidence { id: evidence.id }],
            confidence,
            format!(
                "Extracted from '{paper_title}' (DOI: {doi}); level {} ({})",
                planned.level,
                level_label(planned.level),
            ),
        );

        ReasoningTraceRepository::create(&mut *tx, &trace, claim.id)
            .await
            .map_err(internal_error)?;
        EvidenceRepository::create(
            &mut *tx,
            &evidence,
            epigraph_db::EvidenceEdge::supports(edge_key).on_claim_inserted_here(),
        )
        .await
        .map_err(internal_error)?;
        ClaimRepository::update_trace_id_conn(&mut tx, claim.id, trace.id)
            .await
            .map_err(internal_error)?;

        let (_row, _was_created) = epigraph_db::create_ingest_written_edge_if_absent_conn(
            &mut tx,
            edge_key,
            tool_name,
            agent_id,
            paper_id,
            "paper",
            persisted_id,
            "claim",
            "asserts",
            Some(planned.properties.clone()),
        )
        .await
        .map_err(internal_error)?;

        // The ingest record: this walk CREATED the claim.
        epigraph_db::ClaimIngestRepository::record_signed_conn(
            &mut tx,
            edge_key,
            paper_id,
            persisted_id,
            agent_id,
            true,
            &recorded_authors,
            tool_name,
            &pipeline_version,
        )
        .await
        .map_err(internal_error)?;
        // AUTHORSHIP (backlog 261a3bba): the ingesting agent AUTHORED the
        // claim this walk created, as an `agent -AUTHORED-> claim` edge, the
        // convention the submit paths and the workflow ingests already follow.
        // Before it the ingester was named only inside the record above
        // (`ingested_by`), so a reader crediting agents through that edge
        // missed every ingested claim. On this transaction, so the claim never
        // lands without it; only here, so a converged claim keeps its
        // creator's edge and gets none from this walk.
        epigraph_ingest_executor::record_caller_authorship(
            &mut tx,
            edge_key,
            agent_id,
            &[persisted_id],
            tool_name,
        )
        .await
        .map_err(internal_error)?;

        embed_queue.push((persisted_id, planned.content.clone()));

        if planned.level == 2 {
            para_new_count += 1;
            if let Some(path) = para_id_to_path.get(&planned.id) {
                new_paragraph_paths.push(path.clone());
            }
        }

        // Atoms (level 3) are the units we trust to carry CDST evidence.
        if planned.level == 3 {
            // The methodology weight applies once, in the mass for a typed
            // atom and as the fold's discount for an untyped one (331f7e57).
            ds_entries.push(BatchDsEntry::ingest_atom(
                persisted_id,
                confidence,
                weight,
                planned.evidence_type.clone(),
                // Declared labeled axis, or None for the binary frame (#222).
                planned.axis.clone(),
            ));
        }

        id_map.insert(planned.id, persisted_id);
        claim_ids.push(persisted_id.to_string());

        // Touch source_url (kept for parity with V2 evidence formatting; the
        // current EvidenceType::Literature already carries the DOI).
        let _ = &source_url;
    }

    // Backlog 411124c3: an atom an earlier walk stored but whose post-commit DS
    // half was lost has no BBA, and a retry converges on it, so it is wired
    // here with the walk's new atoms.
    //
    // A converged claim that is waiting for review (migration 417) stays a
    // candidate and is never given belief here; it is reported.
    lock_waiting_link_ends(&mut tx, viewer, &plan.edges, &id_map, &converged_ids).await?;
    lock_links_between_stored(&mut tx, &plan.edges, &id_map, &converged_ids).await?;
    let mut waiting_candidates =
        waiting_candidates_of(&mut tx, viewer, &converged_ids, &[]).await?;
    converged_atoms.retain(|a| {
        let id = a.entry.claim_id.to_string();
        waiting_candidates.iter().all(|w| w.id != id)
    });
    let backfill = atoms_missing_a_bba(
        &mut tx,
        viewer,
        agent_id,
        decl,
        converged_atoms,
        &ds_entries,
    )
    .await?;
    let atom_bbas_backfilled = backfill.len();
    let converged_atoms_retired =
        count_retired(&mut tx, viewer, paper_id, converged_atom_ids).await?;
    ds_entries.extend(backfill);

    // ── 5. Plan edges (decomposes_to / section_follows / supports / authored placeholders) ──
    let mut relationships_created = 0_usize;
    let mut written_edges: Vec<PlanEdgeForDs> = Vec::new();
    // `decomposes_to` edges the database refused onto a converged claim that
    // is another group's root (DCR01); skipped, the rest is written.
    let mut refused_root_attach: Vec<RefusedRootAttach> = Vec::new();
    // Links the database refused because their source is another group's
    // public claim (LNK01); skipped likewise.
    let mut refused_source_links: Vec<RefusedSourceLink> = Vec::new();
    for edge in &plan.edges {
        // An edge to or from a claim this walk does not write (a spine walk's
        // atoms) is not written either.
        if skipped_ids.contains(&edge.target_id) || skipped_ids.contains(&edge.source_id) {
            continue;
        }
        let (src, src_type) = if edge.source_type == "author_placeholder" {
            let idx = edge.properties["author_index"].as_u64().unwrap_or(0) as usize;
            let Some(&agent_uuid) = author_agent_map.get(&idx) else {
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

        // Filter self-loops introduced by content-hash dedup collapsing
        // distinct planned UUIDs onto the same persisted claim. Since
        // structural nodes keep their document-scoped ids, the old
        // paragraph-equals-its-sole-atom collapse no longer happens; this
        // still guards atom-to-atom collapse within one document. The
        // semantically correct outcome is a no-op decomposition; the DB
        // would otherwise reject this with edges_no_self_loop.
        if src == tgt && src_type == edge.target_type {
            continue;
        }

        // An author's attribution is an ingest-written edge (the card and
        // the provenance reads trust it by its marker); every other plan edge
        // is written without the marker, a smuggled one dropped.
        let (row, was_created) =
            if is_author_attribution(edge) && id_map.contains_key(&edge.target_id) {
                epigraph_db::create_ingest_written_edge_if_absent_conn(
                    &mut tx,
                    edge_key,
                    tool_name,
                    agent_id,
                    src,
                    &src_type,
                    tgt,
                    &edge.target_type,
                    &edge.relationship,
                    Some(edge.properties.clone()),
                )
                .await
                .map_err(internal_error)?
            } else if src_type == "claim" && edge.target_type == "claim" {
                match write_claim_link(
                    &mut tx,
                    edge_key,
                    src,
                    tgt,
                    &edge.relationship,
                    epigraph_db::without_ingest_marker(edge.properties.clone()),
                )
                .await?
                {
                    ClaimLink::Written(row, was_created) => (row, was_created),
                    ClaimLink::SourceRefused => {
                        tracing::warn!(
                            target: "tenancy.scoped_write",
                            source_id = %src,
                            target_id = %tgt,
                            relationship = %edge.relationship,
                            "ingest converged on a public claim of a group this agent does not \
                             write, and the document links from it; that link was refused (LNK01) \
                             and skipped, the rest of the document was written"
                        );
                        refused_source_links.push(RefusedSourceLink {
                            source_id: src.to_string(),
                            target_id: tgt.to_string(),
                            relationship: edge.relationship.clone(),
                        });
                        continue;
                    }
                    ClaimLink::RootAttachRefused => {
                        tracing::warn!(
                            target: "tenancy.scoped_write",
                            source_id = %src,
                            target_id = %tgt,
                            "ingest converged on a claim that is the root of a tree in a group \
                             this agent does not write; its decomposes_to edge was refused \
                             (DCR01) and skipped, the rest of the document was written"
                        );
                        refused_root_attach.push(RefusedRootAttach {
                            source_id: src.to_string(),
                            target_id: tgt.to_string(),
                        });
                        continue;
                    }
                }
            } else {
                EdgeRepository::create_if_absent_including_retracted_signed_conn(
                    &mut tx,
                    edge_key,
                    src,
                    &src_type,
                    tgt,
                    &edge.target_type,
                    &edge.relationship,
                    Some(epigraph_db::without_ingest_marker(edge.properties.clone())),
                    None,
                    None,
                )
                .await
                .map_err(internal_error)?
            };
        relationships_created += usize::from(was_created);

        // The edge's DS factor is wired AFTER the walk commits (step 6), on its
        // own stamped transaction. Record what that needs;
        // `belief_edges` picks the ones that carry belief.
        written_edges.push(PlanEdgeForDs {
            edge_id: row.id,
            was_created,
            source_id: src,
            source_type: src_type,
            target_id: tgt,
            target_type: edge.target_type.clone(),
            relationship: edge.relationship.clone(),
            needs_factor: true,
        });
    }
    let converged_edges: Vec<Uuid> = written_edges
        .iter()
        .filter(|e| !e.was_created)
        .map(|e| e.edge_id)
        .collect();
    waiting_candidates.extend(waiting_candidates_of(&mut tx, viewer, &[], &converged_edges).await?);

    let factor_edges = if levels == IngestLevels::Spine {
        Vec::new()
    } else {
        belief_edges(&mut tx, viewer, written_edges).await?
    };

    // ── 5b. Mark paper as processed by this pipeline — INSIDE the walk ──
    // Idempotent PER STAMP: the first ingest at a given `pipeline_version`
    // stamps the edge and re-runs at that version (full paper after abstract,
    // or ingest_document_spine + ingest_document_inline) write none, while each
    // chunk of a chunked ingest (`...:ch{n}`) writes its own. Deduplicating on
    // the (paper, agent, processed_by) triple alone kept only the FIRST chunk's
    // stamp (G8 review).
    //
    // In the same transaction as the claims on purpose: `processed_by` is what
    // `check_already_ingested` reports, and this path runs DETACHED, so that
    // edge is the caller's only way to learn whether the queued ingest landed.
    // Written with the walk, it exists if and only if the walk committed.
    EdgeRepository::create_processed_by_stamp_if_absent_signed_conn(
        &mut tx,
        edge_key,
        paper_id,
        agent_id,
        &pipeline_version,
        tool_name,
    )
    .await
    .map_err(internal_error)?;

    // ── 5c. Record the ingest — INSIDE the walk ──
    // Who ran it, the human that agent is bound to, the prompt snapshot it is
    // running and the ingest workflow it follows, as of now (backlog
    // b7354adc, migration 366): `GET /api/v1/papers` lists the ingest as
    // RECORDED (`derived: false`) from it. Migration 366's recorder computes
    // the human and the snapshot itself and keeps the FIRST record of a
    // (paper, agent) pair, so a re-run records nothing. In this transaction,
    // so it exists if and only if the walk committed, at the instant of the
    // walk's edges.
    epigraph_db::AuthoredByRepository::record_paper_ingest(
        &mut tx,
        paper_id,
        agent_id,
        workflow_id,
        tool_name,
    )
    .await
    .map_err(internal_error)?;

    // ── 5d. Label the converged claims — INSIDE the walk, last ──
    // The label is an UPDATE, so it locks the claim until the walk commits. In
    // id order, the order the DS half and another walk take claims in, not the
    // document's; and last, so the claims are held no longer than that takes.
    // An idempotent add, made when this author may write the claim; see
    // `label_resolved_claim`.
    converged.sort_unstable();
    for claim_id in converged {
        let labels =
            labels_for_resolved_claim(&mut tx, viewer, claim_id, agent_id, &claim_labels).await?;
        if !label_resolved_claim(&mut tx, claim_id, labels).await? {
            converged_unlabelled += 1;
        } else if labels.len() < claim_labels.len() {
            caller_labels_withheld += 1;
        }
    }

    tx.commit().await.map_err(|e| {
        // A deadlock keeps its type: the document can be sent again.
        if e.is_deadlock() {
            return e;
        }
        crate::errors::internal_error_logged(format!("{tool_name}: could not commit"), e)
    })?;

    // ── 6. DS wiring: per-atom BBAs, then edge factors, POST-COMMIT, best-effort ──
    //
    // Its own transactions, stamped from the same author, for the reason
    // `workflow_ingest::execute_workflow_ingest_with_inserted` records: the DS
    // half is best-effort by this tool's contract, so a DS failure must not roll
    // back a document that landed. Several short ones, not one: see `DsHalfRun`.
    // Inside each the per-edge and per-entry work is SAVEPOINT-wrapped by
    // `DsHalfRun::wire_edge` / `auto_wire_ds_batch_reporting`, so one bad entry
    // does not abort the rest of its batch.
    //
    // On the unstamped pool this half was refused at `claim_frames` on BOTH
    // schema configurations, so `claims_ds_wired` was never non-zero there.
    //
    // A spine walk has no DS half: it writes no atoms, and opens no second
    // transaction.
    // `claims_missing_bba`: of the atoms queued for a BBA (`ds_entries`: the
    // walk's new atoms and the backfill), how many have none once this half is
    // done or has stopped. `edges_missing_factor`: the same, of the edges that
    // need a factor (`factors_missing`).
    let mut belief_write_failures = Vec::new();
    let mut belief_wiring_stopped = None;
    let mut edges_outdated_factor = 0;
    let (claims_ds_wired, ds_frame_id, claims_missing_bba, edges_missing_factor) =
        if levels == IngestLevels::Spine {
            (None, None, None, None)
        } else {
            let queued_bbas = ds_entries.len();
            let mut run = DsHalfRun {
                server,
                author,
                grant: resolution.grant(),
                agent_id,
                edges: &factor_edges,
                states: factor_edges
                    .iter()
                    .map(|e| e.needs_factor.then_some(FactorState::Missing))
                    .collect(),
                not_lockable: HashSet::new(),
                incomplete: HashSet::new(),
            };
            let half = run.run(viewer, ds_entries).await;
            belief_write_failures = half.failures;
            edges_outdated_factor = factors_outdated(&factor_edges, &run.states, half.wired_atoms);
            let ends: Vec<(Uuid, Uuid)> = factor_edges
                .iter()
                .map(|e| (e.source_id, e.target_id))
                .collect();
            let structural: HashSet<Uuid> = plan
                .claims
                .iter()
                .filter(|c| c.level < 3)
                .filter_map(|c| id_map.get(&c.id).copied())
                .collect();
            let missing_bbas = queued_bbas.saturating_sub(half.atoms.unwrap_or(0));
            let missing_factors = factors_missing(&ends, &run.states, &structural);
            if let Some(e) = &half.stopped {
                belief_wiring_stopped = Some(stop_reason(e));
                tracing::warn!(
                    paper_id = %paper_id,
                    missing_bbas,
                    missing_factors,
                    "ingest_document ds wiring stopped: {e}. The document is stored and intact; \
                     the atoms and edges it had not reached carry no BBA and no factor until a \
                     re-ingest or a recompute reaches them"
                );
            }
            (
                half.atoms,
                half.frame_id.map(|id| id.to_string()),
                Some(missing_bbas),
                Some(missing_factors),
            )
        };

    // ── 8. The embeddings: queued by `walk_document_and_embed`, on the host ──

    Ok(DocumentWalk {
        paper_id,
        other_scope_copies,
        other_scope_warning,
        stored_title,
        doi,
        author_responses,
        agent_id,
        resolution,
        decl,
        claims_written: claim_ids.len(),
        claims_converged: dedup_count,
        paragraphs_new: para_new_count,
        paragraphs_converged: para_dedup_count,
        new_paragraph_paths,
        relationships_created,
        converged_unlabelled,
        caller_labels_withheld,
        embeds_queued: 0,
        embed_queue,
        claims_ds_wired,
        ds_frame_id,
        claims_missing_bba,
        atom_bbas_backfilled,
        edges_missing_factor,
        belief_write_failures,
        belief_wiring_stopped,
        edges_outdated_factor,
        converged_atoms_retired,
        source_digest_mismatch,
        source_digest_not_recorded,
        refused_root_attach,
        waiting_candidates,
        refused_source_links,
    })
}

/// Before a walk writes the links of `edges`: the shared half of the per-claim
/// link lock on each of their ends that is waiting for review, of the claims in
/// `converged`, to the end of the walk.
///
/// The commit of a waiting claim holds that lock exclusively and gives the
/// claim's links their factors (`CandidateStateRepository::lock_claims_for_commit`).
/// So a commit that comes second finds the walk's links; after one that came
/// first the walk, which reads the states again, finds the claim committed and
/// wires its links itself. `decomposes_to` carries no belief, so a claim that
/// only that edge reaches is not locked.
async fn lock_waiting_link_ends(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    edges: &[epigraph_ingest::common::plan::PlannedEdge],
    id_map: &HashMap<Uuid, Uuid>,
    converged: &[Uuid],
) -> Result<(), ServiceError> {
    let ends: HashSet<Uuid> = edges
        .iter()
        .filter(|e| {
            e.source_type == "claim"
                && e.target_type == "claim"
                && e.relationship != "decomposes_to"
        })
        .flat_map(|e| [e.source_id, e.target_id])
        .filter_map(|planned| id_map.get(&planned).copied())
        .collect();
    let converged: Vec<Uuid> = converged
        .iter()
        .copied()
        .filter(|id| ends.contains(id))
        .collect();
    if converged.is_empty() {
        return Ok(());
    }
    let waiting: Vec<Uuid> = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut *conn,
        viewer,
        &converged,
        &[],
    )
    .await
    .map_err(internal_error)?
    .waiting()
    .map(|(_, id)| id)
    .collect();
    EdgeRepository::lock_link_endpoints_shared(conn, &waiting)
        .await
        .map_err(internal_error)
}

/// Before a walk writes the links of `edges`: the link's own lock
/// (`EdgeRepository::lock_missing_link_facts`) on each one between two claims of
/// `converged` that is not stored yet, to the end of the walk. Another ingest or
/// a link tool may be storing the same link; the one that comes second then
/// finds it. Nobody else can link a claim this walk creates before it commits.
///
/// All at once and in one order, so that two documents that state the same links
/// wait for each other here and not at the links' factors, which they write in
/// their own order. The document's own structure (`decomposes_to`,
/// `continues_argument`, `section_follows`) is left out: it carries no belief,
/// two ingests of one document wait for each other at its paper's row, and a
/// large one has very many such links.
async fn lock_links_between_stored(
    conn: &mut sqlx::PgConnection,
    edges: &[epigraph_ingest::common::plan::PlannedEdge],
    id_map: &HashMap<Uuid, Uuid>,
    converged: &[Uuid],
) -> Result<(), ServiceError> {
    let converged: HashSet<Uuid> = converged.iter().copied().collect();
    let stored = |planned: &Uuid| {
        id_map
            .get(planned)
            .copied()
            .filter(|id| converged.contains(id))
    };
    let links: Vec<(Uuid, Uuid, &str)> = edges
        .iter()
        .filter(|e| {
            e.source_type == "claim"
                && e.target_type == "claim"
                && !matches!(
                    e.relationship.as_str(),
                    "decomposes_to" | "continues_argument" | "section_follows"
                )
        })
        .filter_map(|e| {
            Some((
                stored(&e.source_id)?,
                stored(&e.target_id)?,
                e.relationship.as_str(),
            ))
        })
        .collect();
    EdgeRepository::lock_missing_link_facts(conn, &links)
        .await
        .map_err(internal_error)
}

/// The candidates waiting for review among the rows a walk converged on, as
/// the ingest responses report them. Reads nothing when it converged on none.
async fn waiting_candidates_of(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    edge_ids: &[Uuid],
) -> Result<Vec<WaitingCandidate>, ServiceError> {
    if claim_ids.is_empty() && edge_ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(
        epigraph_db::CandidateStateRepository::uncommitted_among(conn, viewer, claim_ids, edge_ids)
            .await
            .map_err(internal_error)?
            .waiting()
            .map(|(kind, id)| WaitingCandidate {
                kind: kind.as_str(),
                id: id.to_string(),
            })
            .collect(),
    )
}

/// URN prefix for a synthesized (non-DOI) document identity key.
const SYNTHETIC_KEY_PREFIX: &str = "urn:epigraph:doc:";

// Values callers pass to mean "this document has no DOI" are treated as
// ABSENT, not as an identity: keying on them collapsed every DOI-less document
// onto a single shared `papers` row (issue #356 — one node had accrued 1244
// claims from at least four unrelated sources, with their author lists
// unioned). The list lives in epigraph-core so the belief engine's source key
// rejects exactly the same values. Every key a caller supplies is tested with
// its DOI resolver prefixes and trailing `/` peeled, so `doi:unknown`,
// `https://doi.org/unknown` and `unknown/` are absent too (backlog cc71759f).
use epigraph_db::repos::paper::is_placeholder_document_key;

/// Legible-but-bounded slug for the human-readable half of a synthetic key:
/// lowercased, non-alphanumerics collapsed to single `-`, capped at 48 bytes on
/// a char boundary. Only a debugging aid — uniqueness comes from the hash half.
fn key_slug(s: &str) -> String {
    let mut out = String::with_capacity(48);
    let mut pending_dash = false;
    for ch in s.chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
    }
    out
}

/// Synthesize a stable identity key for a document with no usable DOI.
///
/// Shape: `urn:epigraph:doc:<slug>-<16 hex>`. The hash half is the identity;
/// the slug is there so the key is recognisable in logs and `doi:<key>` labels.
///
/// Two hashing bases, in priority order:
///
/// 1. `source.external_id` — the caller's own run/entry id. Identity is the
///    external id ALONE, so a re-ingest that corrects the title or adds authors
///    converges on the same node.
/// 2. Otherwise the source metadata tuple (title, type, journal, year, sorted
///    authors). Deterministic, but a title edit yields a new node — which is
///    why `external_id` is the documented path for authored records.
fn synthetic_document_key(source: &DocumentSource) -> String {
    let (basis, slug_seed) = match source.external_id.as_deref() {
        Some(ext) if !is_placeholder_document_key(ext) => {
            (format!("external_id\u{1f}{}", ext.trim()), ext.to_string())
        }
        _ => {
            let mut authors: Vec<String> = source
                .authors
                .iter()
                .map(|a| a.name.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            authors.sort_unstable();
            authors.dedup();
            let basis = format!(
                "title\u{1f}{}\u{1e}type\u{1f}{:?}\u{1e}journal\u{1f}{}\u{1e}year\u{1f}{}\u{1e}authors\u{1f}{}",
                source.title.trim().to_ascii_lowercase(),
                source.source_type,
                source.journal.as_deref().unwrap_or("").trim(),
                source.year.map_or_else(String::new, |y| y.to_string()),
                authors.join(","),
            );
            (basis, source.title.clone())
        }
    };
    let digest = ContentHasher::to_hex(&ContentHasher::hash(basis.as_bytes()));
    let slug = key_slug(&slug_seed);
    if slug.is_empty() {
        format!("{SYNTHETIC_KEY_PREFIX}{}", &digest[..16])
    } else {
        format!("{SYNTHETIC_KEY_PREFIX}{slug}-{}", &digest[..16])
    }
}

/// True when `key` was synthesized by [`synthetic_document_key`] rather than
/// being a real DOI/URI the caller supplied.
pub fn is_synthetic_key(key: &str) -> bool {
    key.starts_with(SYNTHETIC_KEY_PREFIX)
}

/// The full label set one ingest call applies to every claim it writes or
/// resolves to: `doi:<doi>` first, then the caller's `extraction.labels`
/// (deduplicated, order-preserving). With no caller labels this is exactly
/// `[doi:<doi>]`, the set the writer applied before caller labels existed.
/// `doi:<doi>` is always entry 0: [`labels_for_resolved_claim`] keeps only that
/// entry for a resolved row owned by a group the ingesting agent does not write.
///
/// Validated HERE so every entry point fails closed before any write: the two
/// detached handlers call it before the walk is spawned (a refusal inside the
/// spawned walk would reach only the server log, after the caller was told
/// `queued`), and both cores call it again before
/// their first write, for the callers that reach a core directly (the spine
/// handler, the operator `ingest_document` CLI).
pub fn ingest_claim_labels(
    extraction: &DocumentExtraction,
    doi: &str,
) -> Result<Vec<String>, ServiceError> {
    let mut labels = vec![format!("doi:{doi}")];
    for label in &extraction.labels {
        if !labels.contains(label) {
            labels.push(label.clone());
        }
    }
    epigraph_db::reject_unexpanded_labels(&labels).map_err(db_caller_error)?;
    Ok(labels)
}

// The document-key normalizer is shared with the REST paper routes
// (`epigraph-api` `routes/papers.rs`), so both transports key `papers.doi`
// identically (backlog 90756d26). See `epigraph_db::repos::paper`.
use epigraph_db::repos::paper::canonical_document_key;

/// Resolve the identity key a document's `papers` row is keyed on.
///
/// Priority: real DOI → a DOI spelled as `uri` → arXiv id parsed from `uri` →
/// `external_id` (synthesized key) → plain `uri` → metadata-synthesized key.
/// The DOI comes before the arXiv scan because a registrant's own numbering
/// may look like an arXiv id (`10.1145/3292500.3330701`).
/// A DOI given as a resolver URL or `doi:` (in `doi` or in `uri`) is keyed on
/// the bare DOI ([`canonical_document_key`]).
/// Placeholder DOIs/URIs/external ids (`"unknown"`, `"n/a"`, empty, …, also
/// behind a resolver prefix or with a trailing `/`: `doi:unknown`,
/// `https://doi.org/unknown`, `unknown/`) are treated as absent so they fall
/// through instead of becoming a shared bucket.
///
/// `external_id` outranks a plain `uri` (backlog b69dfb91): a uri is where a
/// document lives, and several works can live at one (an ELN notebook page, a
/// repository landing page), while `external_id` is the caller's identity for
/// the record. Keyed on the uri, two works sharing one merged under one paper
/// node. A uri that IS an identifier (arXiv, DOI) still wins, as `doi` does.
/// Consequence: a document ingested before this change with both a plain uri
/// and an external_id was keyed on the uri, and re-ingesting it now keys a new
/// node. No lookup falls back to the old uri key, because that key may be the
/// merged node this rule exists to stop reusing.
pub fn resolve_doi(extraction: &DocumentExtraction) -> String {
    if let Some(d) = &extraction.source.doi {
        if !is_placeholder_document_key(d) {
            return canonical_document_key(d);
        }
        tracing::warn!(
            "ingest: placeholder DOI treated as absent; synthesizing a stable document key (issue #356). Pass source.external_id to control this key."
        );
    }
    let has_external_id = extraction
        .source
        .external_id
        .as_deref()
        .is_some_and(|ext| !is_placeholder_document_key(ext));
    if let Some(uri) = &extraction.source.uri {
        if !is_placeholder_document_key(uri) {
            let key = canonical_document_key(uri);
            if epigraph_db::repos::paper::is_bare_doi(&key) {
                return key;
            }
            // Another site's page for an arXiv paper. Only a uri that names
            // arXiv is searched: elsewhere a digit run of that shape is a
            // date, or part of a publisher's own number.
            if uri.to_ascii_lowercase().contains("arxiv") {
                if let Some(id) = epigraph_db::repos::paper::arxiv_id_within(uri) {
                    return format!("{}{id}", epigraph_db::repos::paper::ARXIV_DOI_PREFIX);
                }
            }
            if !has_external_id {
                return key;
            }
        }
    }
    synthetic_document_key(&extraction.source)
}

/// Whether `planned` is written by id (`create_with_id_if_absent`) rather than
/// resolved by its text: every structural node, every atom of a non-public
/// ingest ([`PlannedClaim::id_is_document_scoped`]), and every id re-used
/// from this scope's earlier ingest of the document (`adopted`).
fn writes_by_id(planned: &PlannedClaim, adopted: &HashSet<Uuid>) -> bool {
    planned.id_is_document_scoped() || adopted.contains(&planned.id)
}

/// The document key a compound claim's id is derived from: one string for
/// every spelling of `key` that names the same document
/// (`document_identity_key`, case-folded), so an ingest under a case variant
/// of a DOI derives the same ids, as `merge-papers` treats the two rows. A key
/// that is a plain URL has no such identity and is used in its canonical
/// spelling.
fn claim_id_document_key(key: &str) -> String {
    let canonical = canonical_document_key(key);
    epigraph_db::repos::paper::document_identity_key(&canonical).unwrap_or(canonical)
}

/// The compound (thesis, section, paragraph) ids of `plan`.
fn compound_ids(plan: &IngestPlan) -> impl Iterator<Item = Uuid> + '_ {
    plan.claims.iter().filter(|c| c.level < 3).map(|c| c.id)
}

/// The plan a document ingest writes into the scope `decl` declares, on the
/// walk's own transaction `conn`, for the document keyed `doi` and its
/// in-scope paper row `paper_id`.
///
/// Compound ids are derived from the document's key ([`claim_id_document_key`],
/// `build_ingest_plan_keyed`, backlog 216db143), so two documents with one
/// title share no structural claim. A document ingested before that keeps, claim
/// by claim, the ids a paper row of ITS key records
/// ([`PaperRepository::recorded_under_keys_conn`]); the same id recorded only
/// by another document of that title is not taken.
///
/// A PUBLIC ingest's atoms keep their global ids.
/// A `private` or `team` ingest gets ids derived from its owning group
/// (backlog 8f56a641), so the same document in
/// two groups is two sets of claims and neither group's ingest can converge
/// onto, or report, the other's rows. Re-ingesting a document this scope
/// already ingested under GLOBAL ids (before ids were scope-derived) keeps
/// those ids, claim by claim: [`adopt_recorded_ids`] over what the in-scope
/// paper already asserts ([`PaperRepository::asserted_claims_conn`]) and
/// then over the owning group's own non-public rows holding one of the global
/// plan's ids or stored hashes
/// ([`PaperRepository::own_group_legacy_claims_conn`], the pre-246 case whose
/// paper row was backfilled public; its compound rows only when a paper row of
/// this document's key records them), and last over what that public row of
/// the same document key recorded, when it asserts one of the group's own
/// non-public rows ([`PaperRepository::public_twin_recorded_claims_conn`]:
/// the group's rows and public ones only, which brings back the atoms the
/// pre-246 ingest converged onto a public row). All are read on
/// `conn`, and each is scoped in its SQL, so nothing outside the ingest's own
/// scope is looked up by its text and no other group's non-public row is
/// adopted: a node the earlier ingest resolved to another group's row gets
/// the group's own scoped claim.
/// Returns the plan and the adopted ids, which the walk writes by id
/// ([`writes_by_id`]).
///
/// Not a short-circuit on the paper's `processed_by` stamp: chunked ingests
/// and an abstract-then-full-text re-ingest of one document key rely on
/// node-level dedup to add what is new.
async fn ingest_plan_for_scope(
    conn: &mut sqlx::PgConnection,
    extraction: &DocumentExtraction,
    decl: epigraph_core::TenancyDecl,
    doi: &str,
    paper_id: Uuid,
) -> Result<(IngestPlan, HashSet<Uuid>), ServiceError> {
    let scope = match decl {
        epigraph_core::TenancyDecl::Declared {
            visibility: epigraph_core::Visibility::Public,
            ..
        } => None,
        epigraph_core::TenancyDecl::Declared { owner_group_id, .. } => Some(owner_group_id),
        epigraph_core::TenancyDecl::Inherited => {
            return Err(crate::errors::internal_error_text(
                "document ingest: the ingest's tenancy did not resolve to an owner group",
            ));
        }
    };
    let document_key = claim_id_document_key(doi);
    let keyed = build_ingest_plan_keyed(extraction, &document_key, scope);
    // This scope's plan as it was derived before the key was in it.
    let unkeyed = build_ingest_plan_scoped(extraction, scope);
    let global = build_ingest_plan(extraction);
    let own_group_rows = match scope {
        None => Vec::new(),
        Some(group) => {
            let global_ids: Vec<Uuid> = global.claims.iter().map(|c| c.id).collect();
            let global_hashes: Vec<Vec<u8>> = global
                .claims
                .iter()
                .map(|c| c.content_hash.to_vec())
                .collect();
            PaperRepository::own_group_legacy_claims_conn(
                &mut *conn,
                group,
                &global_ids,
                &global_hashes,
            )
            .await
            .map_err(internal_error)?
        }
    };
    // Which unkeyed ids THIS document recorded, not another of its title.
    let candidates: Vec<Uuid> = compound_ids(&unkeyed)
        .chain(own_group_rows.iter().map(|(id, _)| *id))
        .collect();
    let recorded_here: HashSet<Uuid> =
        PaperRepository::recorded_under_keys_conn(&mut *conn, &candidates, decl)
            .await
            .map_err(internal_error)?
            .into_iter()
            .filter(|(_, key)| claim_id_document_key(key) == document_key)
            .map(|(id, _)| id)
            .collect();
    let unkeyed_recorded: Vec<(Uuid, Option<[u8; 32]>)> = compound_ids(&unkeyed)
        .filter(|id| recorded_here.contains(id))
        .map(|id| (id, None))
        .collect();
    // Only compound ids are adopted here, and those are written by id anyway.
    let (plan, _) = adopt_recorded_ids(keyed, &unkeyed, &unkeyed_recorded);
    let Some(group) = scope else {
        return Ok((plan, HashSet::new()));
    };
    // What this scope's own paper row recorded first, then the group's own
    // non-public rows under the global plan's ids or stored hashes: an ingest
    // from before migration 246 left its claims asserted by a paper row the
    // migration made public, so the group's in-scope row is new and records
    // nothing (measured: without the second read, its re-ingest wrote every
    // node again under a scoped id). A compound row among them is this
    // document's only if a paper row of its key records it.
    let mut recorded_raw = PaperRepository::asserted_claims_conn(&mut *conn, paper_id)
        .await
        .map_err(internal_error)?;
    let global_compounds: HashSet<Uuid> = compound_ids(&global).collect();
    let global_compound_hashes: HashSet<&[u8]> = global
        .claims
        .iter()
        .filter(|c| c.level < 3)
        .map(|c| c.content_hash.as_slice())
        .collect();
    recorded_raw.extend(own_group_rows.into_iter().filter(|(id, hash)| {
        let compound = global_compounds.contains(id)
            || hash
                .as_deref()
                .is_some_and(|h| global_compound_hashes.contains(h));
        !compound || recorded_here.contains(id)
    }));
    // Last, what the document key's PUBLIC row recorded, when the group's
    // pre-246 ingest wrote through it: the atoms that ingest converged onto
    // an existing public row are recorded only there.
    recorded_raw.extend(
        PaperRepository::public_twin_recorded_claims_conn(&mut *conn, paper_id, group)
            .await
            .map_err(internal_error)?,
    );
    let recorded: Vec<(Uuid, Option<[u8; 32]>)> = recorded_raw
        .into_iter()
        .map(|(id, hash)| (id, hash.and_then(|h| <[u8; 32]>::try_from(h).ok())))
        .collect();
    Ok(adopt_recorded_ids(plan, &global, &recorded))
}

/// Persist one planned claim, routing on the identity class the PLANNER chose.
///
/// Returns `(persisted_id, resolved_to_existing, known_author)`.
/// `resolved_to_existing` means the row was already there with its provenance
/// (trace + evidence) written, so the caller must only wire the `asserts` edge
/// and must NOT clobber it. `known_author` is the row's author when this call
/// already knows it without another read: the ingesting agent for a row it
/// created, the existing row's author for an atom. It is `None` for a
/// document-scoped node the walk resolved to (`ON CONFLICT (id) DO NOTHING`
/// returns nothing about the existing row).
///
/// Two classes, per `epigraph_ingest::common::ids`:
///
/// * **document-scoped (COMPOUND, levels 0–2)** — thesis / section / paragraph.
///   `id = uuid_v5(COMPOUND_NAMESPACE, hash(text) ++ "{document key}\u{1f}{title}\u{1f}{path}")`, so
///   two papers with a section titled "Introduction" get two different ids *by
///   design*. Written with
///   [`ClaimRepository::create_with_id_or_readable_twin_conn`], which binds the
///   caller's id and hash and resolves on `ON CONFLICT (id)`, as the workflow
///   ingest does.
///
///   The legacy [`ClaimRepository::create`] instead re-resolves
///   `SELECT id FROM claims WHERE content_hash = $1`, discarding the planner's
///   id — that is what fused 70 papers onto one `Abstract` node and, through
///   `id_map`, remapped every planned structural edge onto it.
///
/// * **content-addressed (ATOM, level 3)** — `id = uuid_v5(ATOM_NAMESPACE,
///   hash(text))`. Convergence across papers IS the feature (it is how
///   cross-source corroboration finds agreement), so these stay on the
///   content-hash path, among the public claims (this branch serves public
///   ingests only).
///
/// A non-public ingest's atoms are NOT in the second class (backlog
/// 8f56a641): their ids fold in the owning group
/// (`epigraph_ingest::common::ids`, "Scope-derived ids"), so they take the
/// first branch, by id. The content-hash branch looks the text up across
/// every scope and would converge onto (and report) another tenant's row.
/// So does an id [`adopt_recorded_ids`] re-used from this scope's earlier
/// ingest (what its paper recorded, or the group's own non-public row): only
/// that row may be resolved to.
#[allow(clippy::too_many_arguments)]
async fn persist_planned_claim(
    conn: &mut sqlx::PgConnection,
    claim: &Claim,
    planned: &PlannedClaim,
    agent_id: Uuid,
    // The server's signer agent: `claims.signer_id` of a row this call
    // INSERTS, next to the claim's signature (backlog 4ff87716). A row the
    // walk resolves to is never written.
    signer_id: Uuid,
    truth: TruthValue,
    // Tenancy declaration (PR-16): the owner group `IngestTx::owner_decl`
    // resolves (the ingesting agent's own personal group, or its operator's
    // when it is operator-linked), resolved ONCE by the caller above its loop. It was resolved here per
    // planned claim until review: an N-claim document then performed N
    // `pool.acquire()` calls and N identical `SELECT id FROM groups WHERE
    // did_key = ...` round trips for the same agent.
    // `epigraph-ingest-executor::execute_workflow_ingest_plan` already hoists
    // the identical lookup, with a comment saying exactly that; the two
    // siblings now agree.
    decl: epigraph_core::TenancyDecl,
    // The ids [`adopt_recorded_ids`] took over from this scope's earlier
    // ingest of the document: written by id too (see [`writes_by_id`]).
    adopted: &HashSet<Uuid>,
    // The document: of several public rows with an atom's text, the walk takes
    // the one this paper already asserts.
    paper_id: Uuid,
) -> Result<(Uuid, bool, Option<Uuid>), ServiceError> {
    if writes_by_id(planned, adopted) {
        let (stored_id, was_new) = ClaimRepository::create_with_id_or_readable_twin_conn(
            &mut *conn,
            planned.id,
            &planned.content,
            &planned.content_hash,
            agent_id,
            truth,
            &[],
            decl,
            claim
                .signature
                .map(|signature| (claim.public_key, signature, signer_id)),
        )
        .await
        .map_err(internal_error)?;
        // Idempotency is now by id rather than by content hash: re-ingesting
        // the SAME document re-derives the same seed → the same id → conflict →
        // `was_new == false`. Narrow window: a run that dies between this insert
        // and the trace write below leaves the node without trace/evidence, and
        // the retry takes the reuse branch. The old `already_had_trace` probe
        // covered that; closing it again would cost a SELECT per claim.
        return Ok((stored_id, !was_new, was_new.then_some(agent_id)));
    }

    // Atom: content-addressed, so `create` dedupes on content_hash and
    // returns the existing row. Whether THIS call created the row is what its
    // INSERT reports (`create_signed_converging_conn`), never inferred from the
    // row: an existing row is resolved to, never rewritten (no
    // `set_properties`, no trace or evidence hung on it) and never recorded as
    // this ingest's creation, whoever filed it and whether or not it has a
    // trace.
    //
    // The inferred signals this replaces each missed a case. "It has a trace"
    // missed a trace-less row; "another author wrote it" missed the SAME
    // agent's trace-less row: a workflow operation atom written as the
    // caller's own agent (same `atom_id` derivation, no trace), or a claim
    // the agent filed directly without one. Treated as new, the walk
    // overwrote that row's workflow metadata with this document's
    // level/section (breaking step versioning), hung this paper's trace on
    // it, and recorded `created_claim: true`, so the agent's own claim read as
    // the document's literature. On a stamped transaction such writes onto
    // another author's row were also refused by `claims_tenancy`'s WITH CHECK,
    // which took the whole document down (measured before the author signal
    // existed).
    //
    // A public ingest resolves to a public claim only, and a new row may take
    // another id than `planned.id`: the returned id is the row's, `planned.id`
    // only names it in the plan.
    let (persisted, inserted) = ClaimRepository::create_signed_converging_conn(
        &mut *conn,
        claim,
        decl,
        Some(signer_id),
        Some(paper_id),
    )
    .await
    .map_err(internal_error)?;
    let persisted_id: Uuid = persisted.id.into();
    let persisted_author: Uuid = persisted.agent_id.into();
    Ok((persisted_id, !inserted, Some(persisted_author)))
}

/// A level-3 atom a walk converged on, queued for [`atoms_missing_a_bba`].
struct ConvergedAtom {
    entry: BatchDsEntry,
    /// The walk already knows the row is the ingesting agent's own: found by
    /// content hash, which reports its author. `false` for a row found by id,
    /// whose author and scope [`atoms_missing_a_bba`] reads.
    author_verified: bool,
}

/// The entries of `converged` (level-3 atoms a walk converged on) that the
/// walk may give the BBA an earlier walk's lost post-commit DS half left
/// missing (backlog 411124c3), deduplicated and minus any atom already in
/// `queued`.
///
/// An atom qualifies only when it is the ingesting agent's own and carries no
/// BBA of its own:
///
/// * **Own.** A row found by content hash is admitted by the walk only when
///   its author is `agent_id` (`author_verified`). A row found by id carries
///   no author, so it is read here, on the walk's transaction through
///   `viewer`, and admitted only when its author is `agent_id`, it is NOT
///   public, and its owner group is the one `decl` writes into. A public row
///   is never admitted: a BBA attached to a public claim the writer cannot
///   write is public, and its recompute would move that claim's public
///   belief, so a private ingest would publish its confidence. An id the read
///   does not return is not admitted. When `decl` names no owner group, no
///   by-id row is admitted.
/// * **No BBA of its own** is no row with no perspective and no slot, from
///   any agent: an edge factor or an evidence BBA on the atom (slot-keyed)
///   does not count, so an atom carrying only those still qualifies. A
///   RETRACTED own row counts, so a deliberate retraction is never undone. A
///   concurrent walk of the same agent wiring the same atom writes the same
///   `(claim, frame, agent)` key, which the BBA upsert keeps as one row.
///
/// # Errors
/// An internal error when a read fails (the walk's transaction is then
/// unusable and nothing commits).
async fn atoms_missing_a_bba(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    agent_id: Uuid,
    decl: epigraph_core::TenancyDecl,
    converged: Vec<ConvergedAtom>,
    queued: &[BatchDsEntry],
) -> Result<Vec<BatchDsEntry>, ServiceError> {
    if converged.is_empty() {
        return Ok(Vec::new());
    }
    let by_id: Vec<Uuid> = converged
        .iter()
        .filter(|c| !c.author_verified)
        .map(|c| c.entry.claim_id)
        .collect();
    let own_by_id: HashSet<Uuid> = match decl.owner_group_bind() {
        Some(group) if !by_id.is_empty() => {
            ClaimRepository::tenancy_and_author_of_conn(&mut *conn, viewer, &by_id)
                .await
                .map_err(internal_error)?
                .into_iter()
                .filter(|(_, visibility, owner_group, author)| {
                    visibility != "public" && *owner_group == group && *author == agent_id
                })
                .map(|(id, ..)| id)
                .collect()
        }
        _ => HashSet::new(),
    };
    let own: Vec<BatchDsEntry> = converged
        .into_iter()
        .filter(|c| c.author_verified || own_by_id.contains(&c.entry.claim_id))
        .map(|c| c.entry)
        .collect();
    if own.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = own.iter().map(|e| e.claim_id).collect();
    let wired: HashSet<Uuid> =
        epigraph_db::MassFunctionRepository::get_for_claims(&mut *conn, viewer, &ids)
            .await
            .map_err(internal_error)?
            .into_iter()
            .filter(|row| row.perspective_id.is_none() && row.slot_kind.is_none())
            .map(|row| row.claim_id)
            .collect();
    let mut seen: HashSet<Uuid> = queued.iter().map(|e| e.claim_id).collect();
    Ok(own
        .into_iter()
        .filter(|e| !wired.contains(&e.claim_id) && seen.insert(e.claim_id))
        .collect())
}

/// How many of `converged` (atoms a walk of `paper_id` converged on) are
/// retired claims, with one WARN each: the document's text then rests on a
/// claim that was superseded or marked a duplicate, because no current claim
/// holds that text.
///
/// # Errors
/// An internal error when a read fails.
async fn count_retired(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    paper_id: Uuid,
    mut converged: Vec<Uuid>,
) -> Result<usize, ServiceError> {
    converged.sort_unstable();
    converged.dedup();
    if ClaimRepository::are_all_current(&mut *conn, viewer, &converged)
        .await
        .map_err(internal_error)?
    {
        return Ok(0);
    }
    let mut retired = 0_usize;
    for claim_id in converged {
        let current = ClaimRepository::is_current_conn(&mut *conn, viewer, claim_id)
            .await
            .map_err(internal_error)?;
        if current == Some(false) {
            tracing::warn!(
                %paper_id,
                %claim_id,
                "ingest converged on a retired claim: no current claim holds the atom's text"
            );
            retired += 1;
        }
    }
    Ok(retired)
}

fn methodology_from_planned(planned: &PlannedClaim) -> Methodology {
    match planned.methodology.as_deref() {
        Some("statistical" | "instrumental" | "computational") => Methodology::Instrumental,
        Some("deductive") => Methodology::Deductive,
        Some("inductive") => Methodology::Inductive,
        Some("visual_inspection") => Methodology::VisualInspection,
        Some("expert_elicitation") => Methodology::Heuristic,
        _ => Methodology::Extraction,
    }
}

const fn level_label(level: u8) -> &'static str {
    match level {
        0 => "thesis",
        1 => "section",
        2 => "paragraph",
        3 => "atom",
        _ => "unknown",
    }
}

/// Core spine ingest: thesis + sections + paragraphs (levels 0–2) only.
/// Atoms in the extraction are ignored; the agent atomizes only the NEW
/// paragraph paths returned here, then submits via `ingest_document_inline`.
///
/// Ordering guarantee: the builder iterates sections then paragraphs in
/// extraction order, so `new_paragraph_paths` is in document order.
///
/// `choice` is required, for the reason [`do_ingest_document`] gives: every
/// spine node it CREATES is written with it.
///
/// The same walker as [`do_ingest_document`], at [`IngestLevels::Spine`]:
/// one transaction stamped from the ingesting agent, so a refusal reaches the
/// caller (this path is synchronous) and leaves nothing behind.
pub async fn do_ingest_document_spine<H: IngestHost>(
    server: &H,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
) -> Result<IngestDocumentSpineResponse, ServiceError> {
    spine_walk(server, viewer, extraction, auth, choice, None, false).await
}

/// [`do_ingest_document_spine`], recording `workflow_id` on the paper's
/// ingest entry.
pub async fn spine_walk<H: IngestHost>(
    server: &H,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    workflow_id: Option<Uuid>,
    strict: bool,
) -> Result<IngestDocumentSpineResponse, ServiceError> {
    let walk = walk_document_and_embed(
        server,
        viewer,
        extraction,
        auth,
        choice,
        None,
        workflow_id,
        IngestLevels::Spine,
        strict,
    )
    .await?;
    Ok(IngestDocumentSpineResponse {
        paper_id: walk.paper_id.to_string(),
        paper_title: walk.stored_title,
        synthesized_key: is_synthetic_key(&walk.doi),
        doi: walk.doi,
        authors: walk.author_responses,
        ingested_by: walk.agent_id.to_string(),
        paragraphs_new: walk.paragraphs_new,
        paragraphs_deduped: walk.paragraphs_converged,
        paragraphs_embedding_queued: walk.embeds_queued,
        paragraphs_embedded: walk.embeds_queued,
        new_paragraph_paths: walk.new_paragraph_paths,
        converged_claims_unlabelled: walk.converged_unlabelled,
        converged_claims_caller_labels_withheld: walk.caller_labels_withheld,
        already_ingested: walk.paragraphs_new == 0 && walk.paragraphs_converged > 0,
        source_digest_mismatch: walk.source_digest_mismatch,
        source_digest_not_recorded: walk.source_digest_not_recorded,
        refused_root_attach: walk.refused_root_attach,
        waiting_candidates: walk.waiting_candidates,
        refused_source_links: walk.refused_source_links,
        other_scope_copies: walk.other_scope_copies,
        other_scope_warning: walk.other_scope_warning,
    })
}

// ────────────────────────────────────────────────────────────────────────────
// The walk's answers (moved from the MCP crate's `types`, which re-exports them)
// ────────────────────────────────────────────────────────────────────────────

/// One author of an ingested document, as the walk resolved it (backlog
/// 94cc12db): the ingest responses' `authors[]`. `agent_id` and `name` are
/// the two fields those entries always had; the rest say how the node was
/// chosen and what was written for it.
#[derive(Debug, Serialize)]
pub struct IngestAuthorReport {
    /// The agent the `authored` edge comes from (and the `asserts` edges,
    /// when `asserts_claims` is true).
    pub agent_id: String,
    /// The name as the extraction spelled it.
    pub name: String,
    /// The author's index in `source.authors` (gaps where a placeholder or a
    /// system identity was skipped).
    pub position: usize,
    /// The canonical ORCID this author is matched on: the entry's, or on
    /// `kept_orcid` the one this ingester gave earlier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orcid: Option<String>,
    /// `explicit` (an `agent_id`: given now, or kept from an earlier ingest of
    /// this document), `matched` (the author's node existed and, for an author
    /// known by name only, no other agent has this name), `created` (it did
    /// not, and none does), or
    /// `ambiguous` (other agents have this name: see `candidates`; the ingest
    /// attached the name-derived node, never one of them).
    pub status: &'static str,
    /// What the walk did: `attached_given` (this call's `agent_id`),
    /// `kept_attached` (no `agent_id` now, but this ingester attached one for
    /// this spelling on an earlier run, and it stays the author),
    /// `retracted_name_key` (the name-derived author was removed from this
    /// paper by an operator replacement: nothing is written for it and it
    /// asserts nothing; the replacing agent is in `also_at_position`),
    /// `reused_name_key` or `created_name_key` (known by name only: the node
    /// the ingest itself created for this name), `kept_unverified` (known by
    /// name only, and the document already lists a node for this name that is
    /// not shown to be the ingest's own: it stays as it is and gets no new
    /// edge; give the author's `orcid` to credit the work), `reused_orcid` or
    /// `created_orcid` (matched on the entry's `orcid`), `kept_orcid` (no
    /// `orcid` now, but this ingester gave one for this spelling earlier, and
    /// the name is one entry and one author of the document as this ingester
    /// listed it), `kept_ambiguous` (this ingester gave several authors of
    /// this name by `orcid` or `agent_id`, and this entry does not say which:
    /// the one at its position is shown, the others are in
    /// `also_at_position`, and none gets anything new; give the `orcid` or
    /// `agent_id` to credit the work), or
    /// `retracted_orcid` (as `retracted_name_key`, for an ORCID's node).
    pub action: &'static str,
    /// Who vouches for THIS ingester's attribution (each ingest principal
    /// keeps an `authored` row of its own): `name_derived` (the name path),
    /// `orcid` (matched on the document's ORCID),
    /// `caller` (the agent is the ingester), `operated_by_caller` (the
    /// ingester is the human the agent acts for), `confirmed` (this
    /// ingester's own earlier non-pending attachment, re-named now that it no
    /// longer speaks for the agent: it stays as written and adds no
    /// `asserts`), or `pending_countersign` (the authorship is this
    /// ingester's word, see `pending_ingested_by`; the agent is listed as a
    /// pending author in this ingester's listing of the paper and asserts
    /// none of its claims; the named agent, or its live operator, confirms
    /// or declines it with `countersign_authorship`). Another ingester's
    /// row, pending or not, never decides this one. On `kept_ambiguous` it says
    /// how this ingester gave the author shown.
    pub attribution: &'static str,
    /// True when this agent's `asserts` edges onto the document's claims were
    /// written by this call: only when this ingester speaks for the agent
    /// (`caller` / `operated_by_caller`) and its authorship is not pending.
    pub asserts_claims: bool,
    /// On a `pending_countersign` author, the ingester recorded on this
    /// ingester's own stored authorship: always this call's ingester.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_ingested_by: Option<String>,
    /// The attached agent's own `display_name`, on an `explicit` author.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// On an author matched on ORCID whose node existed: the name that node
    /// carries, when it is not `name` in another case, spacing or ASCII
    /// punctuation. For the caller to check that the ORCID is this person's.
    /// The ingest went through, the node keeps its name, and this paper lists
    /// the author as `name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_name: Option<String>,
    /// The name-derived author an earlier ingest attached for this entry's
    /// spelling, which this call's `agent_id` or `orcid` replaced: its
    /// `authored` edge on
    /// this paper and its `asserts` edges onto this paper's claims were
    /// retracted (a claim another of its papers also asserts keeps its edge).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced: Option<ReplacedAuthor>,
    /// Other agents the document already lists as an author at this same
    /// `position`, left in place: an earlier ingest with a different spelling
    /// or order (replacement follows this entry's own spelling: an
    /// `agent_id` given with a different spelling than the name-derived
    /// author's is ADDED here, beside it), or another ingester's explicit
    /// attachment by this spelling (pending or not, at any position) that a
    /// name-only entry does not keep, or the name-only author another
    /// ingester listed for the spelling of an entry that now has an `orcid`.
    /// This call did not change them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also_at_position: Vec<String>,
    /// Other agents whose case- and accent-folded name equals this author's
    /// (public fields only; `get_agent` gives the card). To make one of them
    /// the author instead, re-ingest with `agent_id` (and this entry's same
    /// spelling) through the operator `ingest-document` CLI: the name-derived
    /// node is then replaced (`replaced`), never kept beside it. Its edges are
    /// administrative, so an MCP server refuses that replacement and writes
    /// nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<AuthorCandidate>,
    /// True when more candidates exist than are listed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub candidates_truncated: bool,
}

/// The name-derived author an `agent_id` or `orcid` replaced on a re-ingest.
#[derive(Debug, Serialize)]
pub struct ReplacedAuthor {
    pub agent_id: String,
    /// Its `authored` edges into this paper retracted (0 or 1).
    pub authored_edges_retracted: u64,
    /// Its `asserts` edges onto this paper's claims retracted.
    pub asserts_edges_retracted: u64,
}

/// An existing agent an absent-`agent_id` author's name also matches.
#[derive(Debug, Serialize)]
pub struct AuthorCandidate {
    pub agent_id: String,
    pub display_name: Option<String>,
    /// Always `exact` (folded name equality).
    pub tier: epigraph_db::MatchTier,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize)]
pub struct IngestDocumentSpineResponse {
    pub paper_id: String,
    /// See `IngestDocumentResponse::paper_title`.
    pub paper_title: Option<String>,
    pub doi: String,
    /// `true` when `doi` is a `urn:epigraph:doc:*` key synthesized because the
    /// document carries no DOI — it is this document's identity, not a real DOI
    /// (issue #356). Poll and label with it exactly as returned.
    pub synthesized_key: bool,
    /// The document's authors, as resolved (see each one's `attribution`).
    pub authors: Vec<IngestAuthorReport>,
    /// The agent that ingested the document (this call's write identity),
    /// shown apart from the authors: it authors the claim rows, and it is
    /// the `ingested_by` of every `pending_countersign` authorship THIS call
    /// wrote (an earlier ingester's pending authorship keeps its own: see
    /// `authors[].pending_ingested_by`).
    pub ingested_by: String,
    pub paragraphs_new: usize,
    pub paragraphs_deduped: usize,
    /// How many of the nodes this call created had their embedding QUEUED, to
    /// be stored after this response, best-effort: 0 when this server has no
    /// embedding provider. Not a count of stored vectors, which this response
    /// cannot know (backlog fdacc14f).
    pub paragraphs_embedding_queued: usize,
    /// DEPRECATED alias of `paragraphs_embedding_queued`, kept for existing
    /// readers. Despite its name it was never a count of stored vectors.
    pub paragraphs_embedded: usize,
    /// Paragraph paths (e.g. `"sections[0].paragraphs[1]"`) that were written
    /// as new in this ingest. Atomize exactly these paragraphs, then call
    /// `ingest_document_inline` with atoms filled for those paths only.
    pub new_paragraph_paths: Vec<String>,
    /// Spine nodes this ingest resolved to that belong to a group the ingesting
    /// agent cannot write, so the document's labels (`doi:` and any caller
    /// `labels`) were not added to them.
    /// See `IngestDocumentResponse::converged_claims_unlabelled`.
    pub converged_claims_unlabelled: usize,
    /// Spine nodes this ingest resolved to whose owning group the ingesting
    /// agent does not write: they got the document's `doi:` label but not the
    /// caller's `labels`.
    /// See `IngestDocumentResponse::converged_claims_caller_labels_withheld`.
    pub converged_claims_caller_labels_withheld: usize,
    /// `true` when every paragraph in the extraction already existed; nothing new was written.
    pub already_ingested: bool,
    /// See `IngestDocumentResponse::source_digest_mismatch`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_digest_mismatch: Option<SourceDigestMismatch>,
    /// See `IngestDocumentResponse::source_digest_not_recorded`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub source_digest_not_recorded: bool,
    /// See `IngestDocumentResponse::refused_root_attach`: a spine walk writes
    /// only structural edges, so this is empty unless a structural node it
    /// converged on is another group's root.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refused_root_attach: Vec<RefusedRootAttach>,
    /// See `IngestDocumentResponse::waiting_candidates`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waiting_candidates: Vec<WaitingCandidate>,
    /// See `IngestDocumentResponse::refused_source_links`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refused_source_links: Vec<RefusedSourceLink>,
    /// See `IngestDocumentResponse::other_scope_copies`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_scope_copies: Vec<DocumentCopy>,
    /// See `IngestDocumentResponse::other_scope_warning`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other_scope_warning: Option<String>,
}

/// A Tier-1 ingest whose `source_text` digests differently from the digest
/// the paper row already records (migration 377's set-once
/// `papers.source_digest`). The ingest completed; the row keeps `stored`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceDigestMismatch {
    /// The digest the paper records: the BLAKE3 (unkeyed, lowercase hex) of
    /// the exact UTF-8 `source_text` of the first Tier-1 ingest that set it.
    pub stored: String,
    /// The BLAKE3 of THIS ingest's `source_text`.
    pub computed: String,
}

#[derive(Debug, Serialize)]
pub struct IngestDocumentResponse {
    pub paper_id: String,
    /// The title the paper holds after this ingest, which can be an earlier
    /// ingest's. `null` when it holds none and belongs to a group the ingesting
    /// agent does not write: this ingest then gave it no title.
    pub paper_title: Option<String>,
    pub doi: String,
    /// `true` when `doi` is a `urn:epigraph:doc:*` key synthesized because the
    /// document carries no DOI — it is this document's identity, not a real DOI
    /// (issue #356). Poll and label with it exactly as returned.
    pub synthesized_key: bool,
    /// The document's authors, as resolved (see each one's `attribution`).
    pub authors: Vec<IngestAuthorReport>,
    /// The agent that ingested the document (this call's write identity),
    /// shown apart from the authors: it authors the claim rows, and it is
    /// the `ingested_by` of every `pending_countersign` authorship THIS call
    /// wrote (an earlier ingester's pending authorship keeps its own: see
    /// `authors[].pending_ingested_by`).
    pub ingested_by: String,
    pub claims_ingested: usize,
    /// How many of the claims this call created had their embedding QUEUED, to
    /// be stored after this response, best-effort: 0 when this server has no
    /// embedding provider. Not a count of stored vectors, which this response
    /// cannot know (backlog fdacc14f).
    pub claims_embedding_queued: usize,
    /// DEPRECATED alias of `claims_embedding_queued`, kept for existing
    /// readers. Despite its name it was never a count of stored vectors.
    pub claims_embedded: usize,
    pub claims_skipped_dedup: usize,
    pub relationships_created: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims_ds_wired: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ds_frame_id: Option<String>,
    /// Atoms this ingest queued for a BBA of their own (the atoms it created,
    /// and those counted in `atom_bbas_backfilled`) that still carry none
    /// after it: 0 when every one was wired. Non-zero when the post-commit DS
    /// half failed for some or all of them; a re-ingest of the same document
    /// by the same agent, into the same scope, wires them. It counts atom BBAs
    /// only; edge factors are counted in `edges_missing_factor`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims_missing_bba: Option<usize>,
    /// Atoms this ingest converged on that carried no BBA of their own,
    /// typically because an earlier ingest's DS half was lost, and that this
    /// ingest queued for one. No ingest gives another agent's atom one. A
    /// private or team ingest gives one only to the agent's non-public atoms
    /// in the ingest's own group, never to a public atom. Such a retry still
    /// reports `already_ingested`.
    pub atom_bbas_backfilled: usize,
    /// Of the document's claim-to-claim relationships that carry belief
    /// (`supports`, `contradicts`, ...), written or found by this ingest and
    /// without a factor when it began: how many still have none after it, so
    /// the source moves no belief on the target. 0 when every one was wired.
    /// An edge from a paragraph, section or thesis that holds no belief, and
    /// that no edge still waiting for a factor leads into, is not counted: it
    /// has nothing to propagate. An edge from an atom that holds no belief, or
    /// from a claim that holds only full ignorance, is. When the post-commit
    /// DS half failed or stopped part-way, a re-ingest of the same document by
    /// the same agent, into the same scope, wires what is left.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edges_missing_factor: Option<usize>,
    /// The atoms and relationships whose own belief write failed in this
    /// ingest. Each is counted in `claims_missing_bba` or
    /// `edges_missing_factor`; so are the relationships that were not tried
    /// because a failure leaves the belief of their source incomplete. A
    /// re-ingest tries all of them again; only the write of a mass function
    /// that a person retracted (RT07) fails each time, and stays listed. The
    /// cause is in the server log. Absent when nothing failed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub belief_write_failures: Vec<BeliefWriteFailure>,
    /// Why the belief wiring stopped before it reached every atom and
    /// relationship: `lock_conflict` (another writer held the same claims
    /// through every repeat) or `error` (the cause is in the server log). What
    /// it had stored stays; `claims_missing_bba` and `edges_missing_factor`
    /// count the rest, which a re-ingest wires. Absent when it ran to the end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief_wiring_stopped: Option<&'static str>,
    /// Relationships of the document that had their factor before this ingest,
    /// taken from a belief that this ingest then added to (it gave their
    /// source, or a claim that leads to it, a mass or a factor an earlier
    /// ingest had left out). A factor is taken once, so they still carry the
    /// earlier belief, and no later ingest counts them again. Absent when 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub edges_outdated_factor: usize,
    /// Atoms whose text only a RETIRED claim holds (superseded, or marked a
    /// duplicate): this ingest converged on it, so the paper asserts a claim
    /// that is no longer current. A current claim with the text is always
    /// taken before a retired one. A `wait: false` walk logs one WARN per
    /// claim instead.
    pub converged_atoms_retired: usize,
    /// Claims this ingest RESOLVED TO (content-addressed convergence onto a row
    /// that already existed) but could not tag with the document's labels (its
    /// `doi:` label and any caller `labels`), because they belong to a group the
    /// ingesting agent cannot write. The paper still `asserts` each of them; only
    /// the labels are missing. Disclosed rather
    /// than swallowed, so a caller counting a paper's claim set by label can
    /// see the gap.
    ///
    /// **Who actually sees it.** This response reaches the operator
    /// `ingest-document` CLI, which calls `do_ingest_document` synchronously,
    /// and the MCP tools `ingest_document` and `ingest_document_inline` in
    /// their default (`wait` omitted or true) mode (`ingest_document_spine`
    /// returns its own response type with the same field). With an explicit
    /// `wait: false` those two tools answer `queued` and run the walk in a
    /// spawned task whose response is dropped — then the count reaches only
    /// the server log (one WARN per unlabelled claim, target
    /// `tenancy.scoped_write`), and a caller that needs the gap must compare
    /// the paper's `asserts` edges against its `doi:` label set itself.
    pub converged_claims_unlabelled: usize,
    /// Claims this ingest RESOLVED TO whose owning group the ingesting agent
    /// does not write, whoever authored them, which got the document's `doi:`
    /// label but NOT the caller's `labels`: caller vocabulary (a `resolved`, a
    /// `policy:` tag) needs control of the claim's group. The operator CLI is
    /// judged the same way, by its acting agent; if that agent's groups could
    /// not be read, every converged claim counts here. Disjoint from `converged_claims_unlabelled` (which counts rows
    /// that got no label at all) and always 0 when the extraction carries no
    /// `labels`. Reaches callers exactly as `converged_claims_unlabelled` does;
    /// a `wait: false` (detached) walk logs one WARN per claim (target
    /// `tenancy.scoped_write`).
    pub converged_claims_caller_labels_withheld: usize,
    pub already_ingested: bool,
    /// Present only for a Tier-1 ingest (the extraction carries
    /// `source_text`) of a paper whose recorded `source_digest` differs from
    /// the BLAKE3 of this ingest's text: the paper keeps the first digest
    /// (set once) and the ingest completed as usual. Absent for a Tier-2
    /// ingest, for a paper this ingest gave its first digest, for one that
    /// already recorded the same digest, for one that records none and gets
    /// none from this ingest (`source_digest_not_recorded`), and for a chunked
    /// ingest (`source.metadata.chapter_index`), whose text is one chunk of the
    /// document and is not recorded. A `wait: false` walk logs it instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_digest_mismatch: Option<SourceDigestMismatch>,
    /// `true` only for a Tier-1 ingest of a paper that records no
    /// `source_digest` and belongs to a group the ingesting agent does not
    /// write: the ingest completed, the paper's fields are its owner's, and it
    /// still records no digest. Absent otherwise. A `wait: false` walk logs it
    /// instead.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub source_digest_not_recorded: bool,
    /// Plan `decomposes_to` edges this ingest did NOT write because the
    /// database refused them (`DCR01`, migration 407): the target is a claim
    /// this ingest converged on that is the ROOT of a tree (no public parent)
    /// in a group the ingesting agent does not write, typically a claim
    /// someone filed on its own that the document repeats. The paper still
    /// `asserts` that claim and records this ingest of it; only the edge
    /// placing it under the document's node is missing, and the claim stays
    /// the root it was. Everything else the document holds was written.
    /// Absent when nothing was refused. A `wait: false` walk logs one WARN
    /// per refused edge (target `tenancy.scoped_write`) instead.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refused_root_attach: Vec<RefusedRootAttach>,
    /// Claims and links the document repeats that are staged and WAITING FOR
    /// REVIEW (migration 417). The ingest points at each and leaves it a
    /// candidate: it moves no belief until a writer of its group commits it.
    /// Absent when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waiting_candidates: Vec<WaitingCandidate>,
    /// Links the document states that this ingest did NOT write because the
    /// database refused them (`LNK01`, migration 482): the link's SOURCE is a
    /// public claim this ingest converged on, owned by a group the ingesting
    /// agent does not write, and a link from a public claim is written by the
    /// team or person that owns it. The paper still `asserts` that claim.
    /// Everything else the document holds was written. Absent when nothing was
    /// refused. A `wait: false` walk logs one WARN per refused link (target
    /// `tenancy.scoped_write`) instead.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refused_source_links: Vec<RefusedSourceLink>,
    /// Readable `papers` rows of the same document in a scope other than
    /// this ingest's (backlog 1b1e16a5): this ingest did not write to them,
    /// so the document now has several copies. Each names its `paper_id` and
    /// `visibility`, never its owning group. Absent when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_scope_copies: Vec<DocumentCopy>,
    /// The warning for `other_scope_copies`; absent when it is empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other_scope_warning: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
const fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// A belief write of a document ingest that failed (see
/// [`IngestDocumentResponse::belief_write_failures`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeliefWriteFailure {
    /// `claim` (an atom's own mass function) or `edge` (a relationship's
    /// factor).
    pub kind: &'static str,
    /// The claim or edge.
    pub id: String,
}

impl BeliefWriteFailure {
    fn new(kind: &'static str, id: Uuid) -> Self {
        Self {
            kind,
            id: id.to_string(),
        }
    }
}

/// One plan `decomposes_to` edge a document ingest skipped because the
/// database refused it as an attach above another group's root claim
/// (`DCR01`; see [`IngestDocumentResponse::refused_root_attach`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefusedRootAttach {
    /// The document's node the edge would have come from.
    pub source_id: String,
    /// The existing claim it would have attached above.
    pub target_id: String,
}

/// A candidate waiting for review that a document ingest converged on (see
/// [`IngestDocumentResponse::waiting_candidates`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WaitingCandidate {
    /// `claim` or `edge`.
    pub kind: &'static str,
    pub id: String,
}

/// One link a document ingest skipped because its source is another group's
/// public claim (`LNK01`; see
/// [`IngestDocumentResponse::refused_source_links`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefusedSourceLink {
    /// The existing claim the link would have come from.
    pub source_id: String,
    pub target_id: String,
    pub relationship: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Document identity keying (issue #356) ──────────────────────────────

    fn src(title: &str) -> DocumentSource {
        DocumentSource {
            title: title.to_string(),
            doi: None,
            external_id: None,
            uri: None,
            source_type: epigraph_ingest::document::schema::SourceType::InternalDocument,
            authors: Vec::new(),
            journal: None,
            year: None,
            metadata: serde_json::Value::Null,
        }
    }

    fn extraction_of(source: DocumentSource) -> DocumentExtraction {
        DocumentExtraction {
            source,
            thesis: None,
            thesis_derivation: Default::default(),
            sections: Vec::new(),
            relationships: Vec::new(),
            source_text: None,
            labels: Vec::new(),
        }
    }

    #[test]
    fn the_caller_is_told_a_fixed_word_for_why_the_wiring_stopped() {
        for (cause, told) in [
            (
                "recompute: error returned from database: canceling statement due to lock timeout",
                "lock_conflict",
            ),
            ("error returned from database: some text", "error"),
        ] {
            assert_eq!(stop_reason(cause), told, "{cause}");
        }
    }

    #[test]
    fn real_doi_is_used_verbatim() {
        let mut s = src("A paper");
        s.doi = Some("10.1000/xyz123".to_string());
        let key = resolve_doi(&extraction_of(s));
        assert_eq!(key, "10.1000/xyz123");
        assert!(!is_synthetic_key(&key));
    }

    fn key_for_doi(doi: &str) -> String {
        let mut s = src("A paper");
        s.doi = Some(doi.to_string());
        resolve_doi(&extraction_of(s))
    }

    fn key_for_uri(uri: &str) -> String {
        let mut s = src("A paper");
        s.uri = Some(uri.to_string());
        resolve_doi(&extraction_of(s))
    }

    /// A resolver-URL or `doi:` spelling of a DOI keys the SAME `papers` row as
    /// the bare DOI. Observed: `https://doi.org/10.1021/acsnano.9b05650` was
    /// stored verbatim, so a `query_paper` on the bare DOI found nothing and
    /// the same DOI could exist under two keys.
    #[test]
    fn resolve_doi_strips_doi_org_url_prefix() {
        let bare = "10.1021/acsnano.9b05650";
        for spelled in [
            "https://doi.org/10.1021/acsnano.9b05650",
            "http://doi.org/10.1021/acsnano.9b05650",
            "https://dx.doi.org/10.1021/acsnano.9b05650",
            "http://dx.doi.org/10.1021/acsnano.9b05650",
            "HTTPS://DOI.ORG/10.1021/acsnano.9b05650",
            "doi:10.1021/acsnano.9b05650",
            "DOI: 10.1021/acsnano.9b05650",
            "  https://doi.org/10.1021/acsnano.9b05650  ",
        ] {
            assert_eq!(key_for_doi(spelled), bare, "source.doi = {spelled:?}");
            assert_eq!(key_for_uri(spelled), bare, "source.uri = {spelled:?}");
        }
        // The suffix's case is part of the stored key: it is NOT lowercased
        // (that would re-key existing rows and their `doi:` labels).
        assert_eq!(
            key_for_doi("https://doi.org/10.1103/PhysRevLett.116.061102"),
            "10.1103/PhysRevLett.116.061102"
        );
        // A doi.org link to an arXiv DOI converges with the arXiv-uri key.
        assert_eq!(
            key_for_uri("https://doi.org/10.48550/arXiv.2606.04990"),
            key_for_uri("https://arxiv.org/abs/2606.04990"),
        );
    }

    /// Only a prefix in front of a DOI-shaped remainder is stripped; anything
    /// else keeps the verbatim key it always had.
    #[test]
    fn resolve_doi_leaves_non_doi_keys_verbatim() {
        for verbatim in [
            "https://doi.org/about",
            "https://doi.org/10.1021",
            "https://doi.org/10.12/short-registrant",
            "https://example.com/report/10.1021/x",
            "https://example.org/eln/entry-42",
        ] {
            assert_eq!(key_for_uri(verbatim), verbatim, "source.uri = {verbatim:?}");
            assert_eq!(key_for_doi(verbatim), verbatim, "source.doi = {verbatim:?}");
        }
        assert_eq!(key_for_doi("10.1000/xyz123"), "10.1000/xyz123");
    }

    #[test]
    fn arxiv_uri_still_resolves_to_arxiv_doi() {
        let mut s = src("A preprint");
        s.uri = Some("https://arxiv.org/abs/2606.04990".to_string());
        assert_eq!(resolve_doi(&extraction_of(s)), "10.48550/arXiv.2606.04990");
    }

    /// A registrant's own numbering may look like an arXiv id
    /// (`3292500.3330701` holds `2500.33307`). A uri that is a DOI is keyed on
    /// that DOI, so the papers of one proceedings keep a key each.
    #[test]
    fn a_doi_uri_holding_an_arxiv_shaped_run_is_keyed_on_the_doi() {
        for doi in [
            "10.1145/3292500.3330701",
            "10.1145/3292500.3330709",
            "10.1145/3292500.3330648",
            "10.1145/3292500.3330649",
        ] {
            for uri in [
                format!("https://doi.org/{doi}"),
                format!("https://dx.doi.org/{doi}"),
                format!("doi:{doi}"),
                doi.to_string(),
                format!("https://dl.acm.org/doi/{doi}"),
                format!("https://dl.acm.org/doi/pdf/{doi}"),
                format!("https://doi.org/{doi}/"),
                format!("https://doi.org/{doi}?download=1"),
                format!("https://doi.org/{doi}#sec1"),
            ] {
                assert_eq!(key_for_uri(&uri), doi, "source.uri = {uri:?}");
            }
        }
    }

    /// A digit run shaped like an arXiv id keys nothing unless the uri names
    /// arXiv, and then only when its month exists.
    #[test]
    fn an_arxiv_shaped_run_counts_only_in_a_uri_that_names_arxiv() {
        for uri in [
            "https://lab.example/eln/2606.04990/notebook",
            "https://lab.example/arxiv/2613.04990",
            "https://lab.example/arxiv/3292500.3330701",
        ] {
            assert_eq!(key_for_uri(uri), uri);
        }
        assert_eq!(
            key_for_uri("https://lab.example/arXiv:2606.04990"),
            "10.48550/arXiv.2606.04990"
        );
    }

    /// Every spelling of an arXiv link still keys the arXiv DOI.
    #[test]
    fn every_arxiv_spelling_still_resolves_to_the_arxiv_doi() {
        for uri in [
            "https://arxiv.org/abs/2606.04990",
            "http://arxiv.org/abs/2606.04990v3",
            "https://arxiv.org/pdf/2606.04990",
            "https://arxiv.org/pdf/2606.04990v2.pdf",
            "https://export.arxiv.org/abs/2606.04990",
            "arXiv:2606.04990",
            "2606.04990",
            "https://doi.org/10.48550/arXiv.2606.04990",
            "https://doi.org/10.48550/arXiv.2606.04990v2",
            "https://doi.org/10.48550/arXiv.2606.04990/",
            "https://doi.org/10.48550/arxiv.2606.04990?download=1",
            "10.48550/arXiv.2606.04990",
        ] {
            assert_eq!(
                key_for_uri(uri),
                "10.48550/arXiv.2606.04990",
                "source.uri = {uri:?}"
            );
        }
        // An old-style id too, also beside an external_id.
        let mut old_style = src("A preprint");
        old_style.uri = Some("https://doi.org/10.48550/arXiv.hep-th/9901001v2".to_string());
        old_style.external_id = Some("eln-7".to_string());
        assert_eq!(
            resolve_doi(&extraction_of(old_style)),
            "10.48550/arXiv.hep-th/9901001"
        );
    }

    /// [`factor_order`] on edges named by letter, as (edges, cyclic) steps.
    fn order_of(edges: &[&str]) -> Vec<(Vec<String>, bool)> {
        let id = |c: u8| Uuid::from_u128(u128::from(c));
        let ends: Vec<(Uuid, Uuid)> = edges
            .iter()
            .map(|e| (id(e.as_bytes()[0]), id(e.as_bytes()[1])))
            .collect();
        let steps = factor_order(&ends);
        let mut all: Vec<usize> = steps.iter().flat_map(|s| s.edges.clone()).collect();
        all.sort_unstable();
        assert_eq!(all, (0..edges.len()).collect::<Vec<_>>(), "each edge once");
        steps
            .into_iter()
            .map(|s| {
                let names = s.edges.iter().map(|&i| edges[i].to_string()).collect();
                (names, s.cyclic)
            })
            .collect()
    }

    fn step(edges: &[&str], cyclic: bool) -> (Vec<String>, bool) {
        (edges.iter().map(ToString::to_string).collect(), cyclic)
    }

    fn named(letters: &str) -> Vec<Uuid> {
        letters
            .bytes()
            .map(|c| Uuid::from_u128(u128::from(c)))
            .collect()
    }

    /// [`factor_runs`] on edges named by letter; a lower-case edge needs no
    /// factor and only takes its place in the order.
    fn runs_of(edges: &[&str]) -> Vec<(Vec<String>, bool)> {
        let plan: Vec<PlanEdgeForDs> = edges
            .iter()
            .map(|e| {
                let ends = named(&e.to_uppercase());
                PlanEdgeForDs {
                    edge_id: Uuid::new_v4(),
                    was_created: true,
                    source_id: ends[0],
                    source_type: "claim".to_string(),
                    target_id: ends[1],
                    target_type: "claim".to_string(),
                    relationship: "supports".to_string(),
                    needs_factor: e.chars().all(char::is_uppercase),
                }
            })
            .collect();
        factor_runs(&plan)
            .into_iter()
            .map(|(run, cyclic)| (run.iter().map(|&i| edges[i].to_string()).collect(), cyclic))
            .collect()
    }

    /// Steps without a cycle join into one run, a cycle is a run of its own,
    /// and an edge that has its factor still decides the order of the others.
    #[test]
    fn a_run_ends_at_a_cycle() {
        assert_eq!(
            runs_of(&["DE", "CD", "BC", "CB", "AB"]),
            [
                step(&["AB"], false),
                step(&["BC", "CB"], true),
                step(&["CD", "DE"], false)
            ]
        );
        assert_eq!(runs_of(&["CD", "bc", "AB"]), [step(&["AB", "CD"], false)]);
    }

    #[test]
    fn a_batch_is_bounded_and_keeps_an_unlockable_claim_alone() {
        let none = HashSet::new();
        assert_eq!(ds_batch_len(&[], &none), 0);
        assert_eq!(ds_batch_len(&named("ABC"), &none), 3);
        let many: Vec<Uuid> = (0..25).map(Uuid::from_u128).collect();
        assert_eq!(ds_batch_len(&many, &none), DS_BATCH);
        let foreign: HashSet<Uuid> = named("X").into_iter().collect();
        assert_eq!(ds_batch_len(&named("ABXC"), &foreign), 2);
        assert_eq!(ds_batch_len(&named("XXAB"), &foreign), 2);
        assert_eq!(ds_batch_len(&named("XAXB"), &foreign), 1);
    }

    /// `P` and `Q` are structure; every other letter is an atom.
    #[test]
    fn an_edge_counts_as_missing_unless_its_source_can_hold_no_belief() {
        use FactorState::{Missing, SourceFactorless, Wired};
        let count = |edges: &[(&str, Option<FactorState>)]| {
            let ends: Vec<(Uuid, Uuid)> = edges
                .iter()
                .map(|(e, _)| (named(e)[0], named(e)[1]))
                .collect();
            let states: Vec<_> = edges.iter().map(|(_, state)| *state).collect();
            factors_missing(&ends, &states, &named("PQ").into_iter().collect())
        };
        assert_eq!(count(&[("AB", None), ("BC", Some(Wired))]), 0);
        assert_eq!(count(&[("AB", Some(Missing)), ("PA", Some(Missing))]), 2);
        // An atom may still get its belief; nothing leads into P.
        assert_eq!(count(&[("AB", Some(SourceFactorless))]), 1);
        assert_eq!(count(&[("PA", Some(SourceFactorless))]), 0);
        assert_eq!(
            count(&[
                ("PQ", Some(SourceFactorless)),
                ("QP", Some(SourceFactorless))
            ]),
            0
        );
        // An edge still to be wired leads into P, and through P into Q.
        assert_eq!(
            count(&[
                ("QA", Some(SourceFactorless)),
                ("PQ", Some(SourceFactorless)),
                ("AP", Some(Missing))
            ]),
            3
        );
    }

    #[test]
    fn a_claims_incoming_edges_are_wired_before_its_outgoing_ones() {
        assert!(order_of(&[]).is_empty());
        assert_eq!(
            order_of(&["CD", "BC", "AB"]),
            [
                step(&["AB"], false),
                step(&["BC"], false),
                step(&["CD"], false)
            ]
        );
        // Two ways into C, one of them longer: C's own edge waits for both.
        let order = order_of(&["CD", "AC", "BC", "AB"]);
        let at = |edge: &str| {
            order
                .iter()
                .position(|(edges, _)| edges.iter().any(|e| e == edge))
                .expect("ordered")
        };
        assert!(at("AB") < at("BC") && at("BC") < at("CD") && at("AC") < at("CD"));
        // A parallel edge (another relationship between the same claims).
        assert_eq!(
            order_of(&["BC", "AB", "AB"]),
            [step(&["AB", "AB"], false), step(&["BC"], false)]
        );
    }

    #[test]
    fn a_cycle_is_one_step_before_the_edges_that_leave_it() {
        assert_eq!(
            order_of(&["CD", "BC", "CB", "AB"]),
            [
                step(&["AB"], false),
                step(&["BC", "CB"], true),
                step(&["CD"], false)
            ]
        );
        assert_eq!(
            order_of(&["CD", "DC", "BC", "AB", "BA"]),
            [
                step(&["AB", "BA"], true),
                step(&["BC"], false),
                step(&["CD", "DC"], true)
            ]
        );
    }

    /// The order is found without recursion: a chain as long as a book's
    /// atom list does not exhaust the stack.
    #[test]
    fn a_long_chain_is_ordered() {
        let id = |n: usize| Uuid::from_u128(n as u128 + 1);
        let n = 200_000;
        let ends: Vec<(Uuid, Uuid)> = (0..n).rev().map(|i| (id(i), id(i + 1))).collect();
        let order: Vec<usize> = factor_order(&ends)
            .into_iter()
            .flat_map(|s| s.edges)
            .collect();
        assert_eq!(order, (0..n).rev().collect::<Vec<_>>());
    }

    /// The core of #356: two unrelated DOI-less documents must NOT share a key.
    #[test]
    fn distinct_doi_less_documents_get_distinct_keys() {
        let a = resolve_doi(&extraction_of(src("V4 pre-flight: layered 18HB joint")));
        let b = resolve_doi(&extraction_of(src("Anatomy & Physiology, Ch. 1")));
        assert!(is_synthetic_key(&a) && is_synthetic_key(&b));
        assert_ne!(a, b, "unrelated DOI-less documents collapsed onto one key");
    }

    /// Every placeholder spelling is treated as absent, not as an identity — so
    /// none of them lands on a shared bucket, and none equals another document's key.
    #[test]
    fn placeholder_dois_are_treated_as_absent() {
        let baseline = resolve_doi(&extraction_of(src("Run 3 summary")));
        for placeholder in ["unknown", "UNKNOWN", " n/a ", "", "None", "-", "TBD"] {
            let mut s = src("Run 3 summary");
            s.doi = Some(placeholder.to_string());
            let key = resolve_doi(&extraction_of(s));
            assert!(
                is_synthetic_key(&key),
                "placeholder {placeholder:?} was kept as an identity key: {key}"
            );
            // Same document metadata ⇒ same synthesized key regardless of which
            // placeholder spelling the caller used.
            assert_eq!(key, baseline);
        }
        // ...and a *different* document with the same placeholder does not collide.
        let mut other = src("Run 4 summary");
        other.doi = Some("unknown".to_string());
        assert_ne!(resolve_doi(&extraction_of(other)), baseline);
    }

    /// Backlog cc71759f: a placeholder behind a DOI resolver prefix, or with a
    /// trailing `/`, is absent in EVERY arm that reads a caller key (`doi`,
    /// `uri`, `external_id`): the document keys exactly as it does with the
    /// arm empty, and two documents carrying the same spelling do not share a
    /// key. Before, `doi:unknown` was kept verbatim (it is not a bare DOI, so
    /// `canonical_document_key` leaves it), and every DOI-less document posted
    /// with it landed on one `papers` row. Spellings are literal.
    #[test]
    fn prefixed_or_slashed_placeholders_are_absent_in_every_arm() {
        let spellings = [
            "doi:unknown",
            "DOI: n/a",
            "https://doi.org/unknown",
            "HTTP://DX.DOI.ORG/TBD",
            "doi.org/none",
            "unknown/",
            "doi:unknown/",
            "https://doi.org/",
        ];
        type Set = fn(&mut DocumentSource, String);
        let arms: [(&str, Set); 3] = [
            ("doi", |s, v| s.doi = Some(v)),
            ("uri", |s, v| s.uri = Some(v)),
            ("external_id", |s, v| s.external_id = Some(v)),
        ];
        let baseline = resolve_doi(&extraction_of(src("Run 3 summary")));
        let other = resolve_doi(&extraction_of(src("Run 4 summary")));
        assert_ne!(baseline, other);
        for (arm, set) in arms {
            for spelling in spellings {
                let mut a = src("Run 3 summary");
                set(&mut a, spelling.to_string());
                let mut b = src("Run 4 summary");
                set(&mut b, spelling.to_string());
                let (ka, kb) = (
                    resolve_doi(&extraction_of(a)),
                    resolve_doi(&extraction_of(b)),
                );
                assert_eq!(
                    ka, baseline,
                    "{arm}={spelling:?} was kept as an identity key: {ka}"
                );
                assert_eq!(kb, other, "{arm}={spelling:?}: {kb}");
            }
        }
        // A real external_id still outranks a uri whose placeholder hides
        // behind a resolver prefix: the uri arm is skipped, not keyed.
        let mut s = src("Run 3 summary");
        s.uri = Some("https://doi.org/unknown".to_string());
        s.external_id = Some("eln-run-v2".to_string());
        let mut t = src("Run 3 summary");
        t.external_id = Some("eln-run-v2".to_string());
        assert_eq!(
            resolve_doi(&extraction_of(s)),
            resolve_doi(&extraction_of(t))
        );
    }

    #[test]
    fn synthesized_key_is_stable_across_calls() {
        let s = src("Run 3 summary");
        assert_eq!(
            resolve_doi(&extraction_of(s.clone())),
            resolve_doi(&extraction_of(s))
        );
    }

    /// `external_id` pins identity: a re-ingest that corrects the title (the
    /// exact case that used to overwrite the shared node's title) converges on
    /// the same node instead of forking a new one.
    #[test]
    fn external_id_pins_identity_across_metadata_edits() {
        let mut a = src("ELN entry: variant V2");
        a.external_id = Some("eln-run-2026-07-23-v2".to_string());
        let mut b = src("ELN entry: variant V2 (joint_bp=84, corrected)");
        b.external_id = Some("eln-run-2026-07-23-v2".to_string());
        b.year = Some(2026);
        assert_eq!(
            resolve_doi(&extraction_of(a)),
            resolve_doi(&extraction_of(b))
        );
    }

    #[test]
    fn distinct_external_ids_do_not_collide() {
        let mut a = src("Sweep variant");
        a.external_id = Some("eln-run-v2".to_string());
        let mut b = src("Sweep variant");
        b.external_id = Some("eln-run-v3".to_string());
        assert_ne!(
            resolve_doi(&extraction_of(a)),
            resolve_doi(&extraction_of(b)),
            "two sweep variants with the same title shared one node"
        );
    }

    /// Backlog b69dfb91: with `doi` null, a plain `uri` keyed the document and
    /// `external_id` was never read, so two different works sharing one uri
    /// (an ELN host page, a repository landing page) merged under one paper
    /// node. `external_id` is the documented identity for a DOI-less record,
    /// so it must keep them apart.
    #[test]
    fn shared_uri_with_distinct_external_ids_does_not_merge() {
        let uri = "https://example.org/eln/notebook";
        let mut a = src("Sweep variant");
        a.uri = Some(uri.to_string());
        a.external_id = Some("eln-run-v2".to_string());
        let mut b = src("Sweep variant");
        b.uri = Some(uri.to_string());
        b.external_id = Some("eln-run-v3".to_string());
        let (ka, kb) = (
            resolve_doi(&extraction_of(a)),
            resolve_doi(&extraction_of(b)),
        );
        assert_ne!(
            ka, kb,
            "two works sharing source.uri but carrying different external_id \
             were keyed onto one paper node"
        );
        assert!(
            is_synthetic_key(&ka) && is_synthetic_key(&kb),
            "the external_id identity, not the shared uri, keys them: {ka} / {kb}"
        );
    }

    /// The same record (same uri, same external_id) still converges, and it
    /// converges with the uri-less spelling of that record: identity is the
    /// external id alone, so adding or correcting the uri does not fork it.
    #[test]
    fn same_external_id_converges_with_or_without_the_uri() {
        let mk = |uri: Option<&str>| {
            let mut s = src("ELN entry: variant V2");
            s.uri = uri.map(str::to_string);
            s.external_id = Some("eln-run-2026-07-23-v2".to_string());
            resolve_doi(&extraction_of(s))
        };
        let with_uri = mk(Some("https://example.org/eln/notebook"));
        assert_eq!(with_uri, mk(Some("https://example.org/eln/notebook")));
        assert_eq!(with_uri, mk(None));
        assert_eq!(with_uri, mk(Some("https://example.org/eln/moved-notebook")));
    }

    /// A uri with no usable external_id keeps the verbatim key it always had,
    /// so rows ingested that way are still found on re-ingest.
    #[test]
    fn uri_without_external_id_keeps_its_verbatim_key() {
        let uri = "https://example.org/eln/entry-42";
        assert_eq!(key_for_uri(uri), uri);
        for placeholder in ["unknown", " n/a ", ""] {
            let mut s = src("A paper");
            s.uri = Some(uri.to_string());
            s.external_id = Some(placeholder.to_string());
            assert_eq!(
                resolve_doi(&extraction_of(s)),
                uri,
                "placeholder external_id {placeholder:?} must not displace the uri key"
            );
        }
    }

    /// A uri that names a real identifier (a DOI resolver link, an arXiv
    /// page) outranks external_id, exactly as a real `doi` does.
    #[test]
    fn identifier_shaped_uri_outranks_external_id() {
        let mut d = src("A paper");
        d.uri = Some("https://doi.org/10.1021/acsnano.9b05650".to_string());
        d.external_id = Some("lab-copy-1".to_string());
        assert_eq!(resolve_doi(&extraction_of(d)), "10.1021/acsnano.9b05650");

        let mut x = src("A preprint");
        x.uri = Some("https://arxiv.org/abs/2606.04990".to_string());
        x.external_id = Some("lab-copy-1".to_string());
        assert_eq!(resolve_doi(&extraction_of(x)), "10.48550/arXiv.2606.04990");

        let mut p = src("A paper");
        p.uri = Some("doi:10.1021/acsnano.9b05650".to_string());
        p.external_id = Some("lab-copy-1".to_string());
        assert_eq!(resolve_doi(&extraction_of(p)), "10.1021/acsnano.9b05650");
    }

    /// A shared uri whose path merely contains an arXiv-shaped digit run
    /// (`2026.1102`, `20261102.14301`) does not name arXiv, so it must not
    /// outrank external_id: keyed on a fabricated `10.48550/arXiv.*` DOI, two
    /// different works at that uri merged exactly as b69dfb91 describes.
    #[test]
    fn digit_run_in_a_shared_uri_is_not_an_arxiv_identifier() {
        for uri in [
            "https://lab.example/eln/2026.1102/notebook",
            "https://lab.example/eln/entry/20261102.14301",
        ] {
            let mut a = src("Sweep variant");
            a.uri = Some(uri.to_string());
            a.external_id = Some("run-a".to_string());
            let mut b = src("Sweep variant");
            b.uri = Some(uri.to_string());
            b.external_id = Some("run-b".to_string());
            let (ka, kb) = (
                resolve_doi(&extraction_of(a)),
                resolve_doi(&extraction_of(b)),
            );
            assert_ne!(ka, kb, "two works at {uri} merged under one key {ka}");
            assert!(
                is_synthetic_key(&ka) && is_synthetic_key(&kb),
                "external_id, not a digit run in {uri}, keys them: {ka} / {kb}"
            );
        }
    }

    #[test]
    fn placeholder_external_id_falls_back_to_metadata() {
        let mut a = src("Report X");
        a.external_id = Some("unknown".to_string());
        assert_eq!(
            resolve_doi(&extraction_of(a)),
            resolve_doi(&extraction_of(src("Report X")))
        );
    }

    /// Authors participate in metadata-derived identity, so the two documents
    /// whose author lists got unioned in #356 key apart even given one title.
    #[test]
    fn authors_disambiguate_same_titled_documents() {
        let mut a = src("Overview");
        a.authors = vec![epigraph_ingest::common::schema::AuthorEntry {
            name: "Lawrence J. Gitman".to_string(),
            affiliations: Vec::new(),
            roles: Vec::new(),
            agent_id: None,
            orcid: None,
        }];
        let mut b = src("Overview");
        b.authors = vec![epigraph_ingest::common::schema::AuthorEntry {
            name: "Amit Shah".to_string(),
            affiliations: Vec::new(),
            roles: Vec::new(),
            agent_id: None,
            orcid: None,
        }];
        assert_ne!(
            resolve_doi(&extraction_of(a)),
            resolve_doi(&extraction_of(b))
        );
    }

    #[test]
    fn author_order_does_not_change_the_key() {
        let mk = |names: [&str; 2]| {
            let mut s = src("Joint work");
            s.authors = names
                .iter()
                .map(|n| epigraph_ingest::common::schema::AuthorEntry {
                    name: (*n).to_string(),
                    affiliations: Vec::new(),
                    roles: Vec::new(),
                    agent_id: None,
                    orcid: None,
                })
                .collect();
            resolve_doi(&extraction_of(s))
        };
        assert_eq!(mk(["Ada", "Grace"]), mk(["Grace", "Ada"]));
    }

    #[test]
    fn synthetic_key_shape_is_urn_slug_hash() {
        let mut s = src("V4 pre-flight: layered 18HB compliant joint");
        s.external_id = Some("eln/run 42".to_string());
        let key = resolve_doi(&extraction_of(s));
        let rest = key
            .strip_prefix(SYNTHETIC_KEY_PREFIX)
            .expect("synthetic keys are URN-prefixed");
        let (slug, hash) = rest.rsplit_once('-').expect("slug-hash shape");
        assert_eq!(slug, "eln-run-42");
        assert_eq!(hash.len(), 16);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// A title of only non-alphanumerics leaves an empty slug; the key must
    /// still be a well-formed, unique URN rather than a dangling prefix.
    #[test]
    fn empty_slug_still_yields_a_valid_key() {
        let key = resolve_doi(&extraction_of(src("!!! ???")));
        let rest = key.strip_prefix(SYNTHETIC_KEY_PREFIX).expect("prefixed");
        assert_eq!(rest.len(), 16);
        assert!(rest.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn key_slug_is_bounded_and_collapses_separators() {
        let long = "a".repeat(200);
        assert!(key_slug(&long).len() <= 48);
        assert_eq!(key_slug("Hello   World -- Again"), "hello-world-again");
        assert_eq!(key_slug("  leading and trailing  "), "leading-and-trailing");
    }
}
