//! Who filed a claim: the `authored_by` block of a claim read
//! (`GET /api/v1/claims/:id`, MCP `get_claim`).
//!
//! A claim names the agent that filed it (`claims.agent_id`). Who-said-what
//! shows, beside that agent, the HUMAN it was bound to, and as a side note the
//! prompt state the agent ran with when it filed the claim. Each part has its
//! own audience, and each is decided under the CALLER's viewer, on the
//! caller's viewer-stamped connection ([`ScopedRead`]), so this block never
//! tells a caller anything it could not already read elsewhere:
//!
//! * **`agent`** `{id, display_name}`: every reader of the claim. The id is
//!   always shown; every NAME in this block (agent, human, ingesters,
//!   `named_by`, `added_by`, paper authors) is read through
//!   `AgentDisclosureRepository::names`, migration 309's rule on the stamped
//!   session: a human principal is named only to readers the rule admits,
//!   and to anyone who can read a claim it (or an agent ever bound to it)
//!   filed, so the filer of a claim the caller reads, and the filer's human,
//!   are always named; an ingester that did not file it, or an author, may
//!   read its `oauth:<client row id>` placeholder instead (migration 322,
//!   operator ruling C7: as a nameless service principal reads).
//! * **`human`** `{id, display_name}`: every reader of the claim. The human
//!   the agent was BOUND to when it filed the claim (`created_at`), read from
//!   the binding RECORD through migration 199's `epigraph_operator_bound_at`:
//!   its operator link from creation until retirement (107; a claim filed
//!   while the link was live keeps naming the operator after it is retired,
//!   and a claim filed before the link existed or after its retirement names
//!   nobody), else the migration-149 client allowance in force then. The one
//!   reach-back is a link recorded already retired (107 section 7), which
//!   names its operator for what the identity filed before it was recorded. At the present instant that is exactly the
//!   agent card's `operator_human`. No client, registration or membership
//!   STATUS is read, so a reader cannot watch a suspension. No `OPERATED_BY`
//!   edge decides it: any edges:write caller can write one between two
//!   agents, so an edge proves nothing about who operates whom, and a forged
//!   edge changes nothing here. A registered human's own claim names no
//!   human (a binding is never to the agent itself).
//! * **`prompt_snapshot`** `{snapshot_id, model, prompt_hash, started_at}`:
//!   the snapshot (161, design D4) the agent was running at the claim's
//!   `created_at`, read through migration 199's
//!   `epigraph_agent_prompt_snapshot_at`, whose gate is 161's prompt-history
//!   gate: the agent's linked human (any link state) and admins. That is the
//!   owner's ruled audience (the model and snapshot stay behind the
//!   prompt-history gate, while the agent and its human are shown to every
//!   reader), set in ONE constant: [`PROMPT_SNAPSHOT_AUDIENCE`]. Prompt TEXT
//!   is never part of this block; it stays behind
//!   `GET /api/v1/agents/:id/prompt-history/blobs/:hash`.
//!
//! # Who is the author: the filer, or the document that created the claim
//!
//! Atoms are content-addressed, so one claim row can be stated directly by
//! an agent and asserted by any number of documents. Who its PRIMARY author
//! is was decided when the row was created, and the document ingest records
//! that at creation ([`ClaimIngestRepository`], a `paper -ingested_claim->
//! claim` record per (paper, claim, ingester), `created_claim: true` only on
//! the ingest that created the row). This block reads that record and
//! nothing else: never a bare `asserts` edge, never content convergence.
//!
//! The block is tagged by `source`:
//!
//! * **`source: "agent"`** `{agent, human, prompt_snapshot, ...}`: no
//!   readable creation record names a document, so the filer is the author
//!   (a claim stated directly, a claim a document later repeated, a claim
//!   ingested before the record existed). The three parts above.
//! * **`source: "literature"`** `{paper, ingested_by, ...}`: the readable
//!   creation record names the document whose ingest created the claim.
//!   `paper` is that document; its `authors` are the claim's PRIMARY authors:
//!   the authors the creating ingest RECORDED when it created the claim
//!   (`ClaimIngestRecord::authors`, written by the walk into the creation
//!   record, reserved against every application writer), whose authorship
//!   of the document is still in force, readable and countersigned. An author
//!   another ingest of the same document key added later (a stranger's
//!   re-ingest naming one more name, or the creator's own) is listed under
//!   `added_authors` with `added_by` (the ingest that wrote the authorship),
//!   never under `authors`: a later ingest never changes who the primary
//!   authors are. `ingested_by` is the filer (the creating ingest's agent,
//!   which the record contract requires to be the claim's filer), with its
//!   human and snapshot under the same rules, never presented as an author.
//!
//!   Each recorded author is backed by the creating ingest's OWN
//!   `authored` row of the document (its ingest-written marker names the
//!   same principal as the record), which says whether that authorship is in
//!   force, readable and awaiting countersignature. Never another ingest's
//!   row: every principal's ingest keeps its own rows (`crate::ingest_written`),
//!   and the person's own countersigned authorship, written by the person's
//!   own ingest, is not the creating ingest's word. So a stranger who names a
//!   registered person on a document the person really authored, and creates
//!   a claim under it, lists the person as PENDING on that claim, named by
//!   the stranger. The record decides WHO may be primary; the creator's own
//!   row can only take an author away (retracted, hidden from this caller,
//!   absent) or mark them pending, never add one.
//!
//!   The one exception is the operator's author replacement (the document
//!   ingest on the maintenance connection replacing a name-derived author by
//!   an explicit agent). When the creating ingest's own row of a recorded
//!   author X was retracted, no row of X by that ingest is in force, and an
//!   in-force authorship row of Y on the document, written by an ingest that
//!   recorded this claim through it at or after X's latest retraction, names
//!   X under `replaces_author` (a reserved key only that replacement writes,
//!   in the transaction that retracts X), Y stands in the record in
//!   X's place (`PaperRepository::recorded_author_replacements_conn`). When
//!   Y already had a row by that ingest, the key is on a separate signed
//!   `author_replacement` edge of the same ingest instead, which counts while
//!   that row is in force. Y is listed with
//!   `replaces` naming X for a privileged session only (the edge key ties Y
//!   to X's name, so it is withheld as on the edge itself): under `authors`,
//!   or under `pending_authors` while Y's row awaits Y's countersignature
//!   (the replacing ingest did not speak for Y; a pending author is never
//!   primary), and under `authors` once Y confirms it. The creation record
//!   is not changed. A `replaces_author` naming an author whose row is still
//!   in force, or one the record never named, changes nothing.
//!
//!   Author names a workflow ingest attributes (`agent -asserts-> claim`
//!   edges with `properties.source = "workflow_attribution"`) are unverified
//!   names: no ingest record or authorship row stands behind them, so they
//!   are never an author here, nor counted on the agent card.
//!
//! Both carry, beside the tag:
//!
//! * **`corroborated_by`**: every OTHER document whose ingest recorded the
//!   claim (a converging document, the same document's later ingesters'
//!   records collapse into one entry), readable to the caller, in record
//!   order, at most [`MAX_PAPERS`]; `corroborated_by_truncated`;
//! * **`ingesters`**: EVERY readable ingest record, the creator's included,
//!   oldest first (at most `claim_ingest::RECORDS_PER_CLAIM_CAP`), each with
//!   its agent, the human that agent was bound to at the time of the ingest,
//!   the document and `created_claim`; `ingesters_truncated`.
//!
//! A record counts only while its document's `asserts` edge onto the claim is
//! in force and readable (the record read's contract), so a caller who cannot
//! read a document's assertion never learns it exists, and the tag tells
//! nothing about records the caller may not read.
//!
//! Each document's authors are read with the paper listing's own columns,
//! predicate and order (`PaperRepository::list_authors_bounded`, sharing them
//! with `list_authors`, the read `query_paper` uses): in-force `authored`
//! edges the caller can read, in position order, in ONE read for every listed
//! document, bounded in SQL, and only the rows written by an ingest that
//! RECORDED THIS CLAIM through that document (the marker's `by` is one of the
//! claim's ingesters of it), each author once. A principal that ingested the
//! same document key without recording this claim adds no author, pending or
//! otherwise, to it. On the creating document an author not in the record
//! (one the creator's own later ingest added, or one another ingester of the
//! claim named) is listed under `added_authors`, with `added_by`. An author
//! an ingester named without speaking for them (`pending_countersign`) is
//! listed under `pending_authors`, with `named_by` (the ingester whose word
//! it is: the row's marker), and never under `authors`, so a pending author
//! is never shown as a primary author. At most [`MAX_PAPER_AUTHORS`] are
//! listed per document (the three lists together): on the creating document
//! the recorded authors first, so no number of later additions can push them
//! out, then position order. Every authorship read is ingest-written
//! (`crate::ingest_written_edge_sql`): a hand-written or pre-marker
//! `authored` edge is no author.
//!
//! A part the caller may not see is `null`, byte for byte the same as a part
//! that does not exist (an agent that never registered a snapshot), so the
//! block is not an oracle for who may read an agent's prompt history.
//!
//! `prompt_hash` is the identity prompt hash (161: the identity key is a
//! function of the model and this hash, so both are the same for every
//! snapshot of one agent). Which files the agent ran with is named by
//! `snapshot_id`, which an admitted caller can look up in
//! `GET /api/v1/agents/:id/prompt-history`.
//!
//! # The same three parts for a paper's ingest
//!
//! `GET /api/v1/papers` shows, per ingest of a paper, who ingested it, with
//! which model and in which ingest workflow (backlog b7354adc).
//! [`AuthoredByRepository::for_paper_ingests`] takes each ingest principal the
//! caller may read with the instant of its oldest readable ingest-written edge
//! on the paper (`PaperRepository::ingest_principals`; nothing else decides
//! which ingests are listed). Then, per principal:
//!
//! * RECORDED, when the document walk wrote the principal's ingest record
//!   ([`AuthoredByRepository::record_paper_ingest`], migration 366) at that
//!   ingest: the human, the snapshot and the workflow it recorded then, read
//!   through 366's reader, which applies the snapshot gate itself. A record
//!   counts only when it is not younger than the principal's oldest readable
//!   write: a record written by a re-ingest of a paper the principal first
//!   ingested before 366 is not about that first ingest.
//! * DERIVED otherwise (papers ingested before 366): the human and the
//!   snapshot for the (agent, instant) pair with the reads `for_claim` uses
//!   for (filer, `created_at`): one spelling of the binding read and one of
//!   the snapshot gate, shared by both. No workflow is derivable.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::errors::DbError;
use crate::pool::ScopedRead;
use crate::repos::claim_ingest::{ClaimIngestRecord, ClaimIngestRepository};
use crate::repos::paper::{PaperAuthorListing, PaperRepository};
use crate::visibility::Viewer;

/// Who may see a claim's `authored_by.prompt_snapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptSnapshotAudience {
    /// Exactly the callers that may read the agent's prompt text (161's
    /// prompt-history gate, design D4): the human the agent is linked to, in
    /// any link state, and admins.
    OperatorAndAdmins,
    /// Every caller that can read the claim.
    ClaimReaders,
}

impl PromptSnapshotAudience {
    /// Migration 199's `p_open` argument.
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(self, Self::ClaimReaders)
    }
}

/// THE OWNER'S CALL, IN ONE PLACE: who sees a claim's prompt snapshot.
/// RULED: [`PromptSnapshotAudience::OperatorAndAdmins`]. The model, prompt
/// hash and snapshot stay behind the prompt-history gate (design D4), the
/// same audience as the prompt text; the agent and its human are shown to
/// every reader regardless of this setting. The value below is the whole
/// switch: the REST and MCP claim tests read it and assert whichever setting
/// is live, and the repo tests drive both settings explicitly.
pub const PROMPT_SNAPSHOT_AUDIENCE: PromptSnapshotAudience =
    PromptSnapshotAudience::OperatorAndAdmins;

/// One agent, as `GET /api/v1/agents/:id` names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthorRef {
    pub id: Uuid,
    pub display_name: Option<String>,
}

/// The prompt snapshot an agent was running at an instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PromptSnapshotAt {
    /// The snapshot row (`GET /api/v1/agents/:id/prompt-history` lists it).
    pub snapshot_id: Uuid,
    pub model: String,
    /// The identity prompt hash (64 hex digits).
    pub prompt_hash: String,
    /// The snapshot's latest recorded start at or before the instant.
    pub started_at: DateTime<Utc>,
}

/// At most this many corroborating documents are listed per claim.
pub const MAX_PAPERS: usize = 10;

/// At most this many authors (primary and pending together) are listed per
/// document.
pub const MAX_PAPER_AUTHORS: usize = 50;

/// An agent with the human it was bound to, and (for the filer only) the
/// prompt snapshot it ran: the filer of a claim row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Filer {
    pub agent: AuthorRef,
    /// The human the agent was bound to when it filed the claim (its binding
    /// record at `created_at`), for every reader; `None` when it was bound to
    /// no human then.
    pub human: Option<AuthorRef>,
    /// `None` both when no snapshot was active and when the caller is not in
    /// the audience.
    pub prompt_snapshot: Option<PromptSnapshotAt>,
}

/// A document node (`papers`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PaperRef {
    pub id: Uuid,
    /// The document key (`papers.doi`: a DOI, or another document key).
    pub doi: String,
    pub title: Option<String>,
}

/// One author of a document, from its `authored` edge, as the paper listing
/// (`PaperRepository::list_authors`) reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PaperAuthor {
    pub id: Uuid,
    pub display_name: Option<String>,
    /// The edge's `position` (the extraction's author index), when it is a
    /// non-negative integer.
    pub position: Option<i64>,
    /// The edge's `role` (`"author"` when absent).
    pub role: String,
    /// The edge's `affiliations` (strings only).
    pub affiliations: Vec<String>,
    /// The authorship is an ingester's word, awaiting the person's
    /// countersignature: such an author is listed under `pending_authors`,
    /// never under `authors`.
    pub pending_countersign: bool,
    /// On a pending authorship, the ingester whose word it is.
    pub named_by: Option<AuthorRef>,
    /// On an author listed under `added_authors`, the ingester whose ingest
    /// wrote the authorship (its ingest-written marker).
    pub added_by: Option<AuthorRef>,
    /// On an author of the creating document (primary, or pending its
    /// countersignature) that an operator replacement put in place of a
    /// recorded author: the author it replaced, shown to a privileged
    /// session only (see the module doc). Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaces: Option<AuthorRef>,
}

/// A document and its authors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PaperAuthorship {
    pub paper: PaperRef,
    /// On the creating document: the claim's primary authors, those the
    /// creating ingest recorded, on its own rows not awaiting
    /// countersignature, in position order. On a corroborating document: the
    /// authors the ingests that recorded the claim through it named, not
    /// awaiting countersignature, in position order.
    pub authors: Vec<PaperAuthor>,
    /// Authors an ingester named without speaking for them, not yet
    /// countersigned, in position order. Never primary.
    pub pending_authors: Vec<PaperAuthor>,
    /// On the creating document only: authors not awaiting countersignature
    /// that the creating ingest did NOT record (added by a later ingest of
    /// the same document key that also recorded this claim, the creator's
    /// own included), each with `added_by`. Never primary. Always empty on a
    /// corroborating document.
    pub added_authors: Vec<PaperAuthor>,
    /// More than [`MAX_PAPER_AUTHORS`] readable authors exist.
    pub authors_truncated: bool,
}

/// One ingest of the claim (one readable ingest record).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ingester {
    /// The ingesting agent.
    pub agent: AuthorRef,
    /// The human that agent was bound to when it ingested (its binding
    /// record at `recorded_at`), for every reader.
    pub human: Option<AuthorRef>,
    /// The document it ingested.
    pub paper_id: Uuid,
    /// This ingest created the claim.
    pub created_claim: bool,
    /// When the ingest recorded the claim.
    pub recorded_at: DateTime<Utc>,
}

/// What both kinds of block carry beside the tag.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Corroboration {
    /// Every other readable document whose ingest recorded the claim, in
    /// record order, at most [`MAX_PAPERS`].
    pub corroborated_by: Vec<PaperAuthorship>,
    /// More than [`MAX_PAPERS`] such documents are readable.
    pub corroborated_by_truncated: bool,
    /// Every readable ingest of the claim, the creating one included, oldest
    /// first.
    pub ingesters: Vec<Ingester>,
    /// More ingest records exist than are listed.
    pub ingesters_truncated: bool,
}

/// A claim its filer stated: no readable creation record names a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentAuthorship {
    #[serde(flatten)]
    pub filer: Filer,
    #[serde(flatten)]
    pub corroboration: Corroboration,
}

/// A claim a document's ingest created: that document's authors are its
/// primary authors, and the filer (the creating ingest's agent) is shown
/// apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiteratureAuthorship {
    /// The creating document and its authors.
    pub paper: PaperAuthorship,
    /// The agent that ran the creating ingest (the claim's filer).
    pub ingested_by: Filer,
    #[serde(flatten)]
    pub corroboration: Corroboration,
}

/// A claim's `authored_by` block, tagged by `source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum AuthoredBy {
    /// The filer stated the claim.
    Agent(AgentAuthorship),
    /// A document's ingest created the claim.
    Literature(LiteratureAuthorship),
}

impl AuthoredBy {
    /// The agent that filed the claim row, with its human and snapshot:
    /// the author for `Agent`, `ingested_by` for `Literature`.
    #[must_use]
    pub fn filer(&self) -> &Filer {
        match self {
            Self::Agent(a) => &a.filer,
            Self::Literature(l) => &l.ingested_by,
        }
    }

    /// The corroborating documents and every ingester.
    #[must_use]
    pub fn corroboration(&self) -> &Corroboration {
        match self {
            Self::Agent(a) => &a.corroboration,
            Self::Literature(l) => &l.corroboration,
        }
    }
}

/// One ingest of a paper as a reader sees it
/// ([`AuthoredByRepository::for_paper_ingests`]): the principal whose
/// document ingest wrote the paper's edges, with its human, its prompt
/// snapshot and its ingest workflow.
///
/// RECORDED (`derived: false`) when the walk wrote the ingest's record
/// (migration 366): the human, snapshot and workflow are the ones it recorded
/// at `ingested_at`. DERIVED (`derived: true`) for an ingest with no record
/// (one that ran before 366): the human and snapshot are read from the
/// binding record and the snapshot history at `first_written_at`, and there
/// is no workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PaperIngest {
    /// The ingesting agent, the human it was bound to at the ingest (for
    /// every reader; `None` when it was bound to no human then, and for a
    /// human's own ingest), and the prompt snapshot it was running then
    /// (`None` both when none was active and when the caller is not in the
    /// audience).
    pub ingested_by: Filer,
    /// The principal's oldest readable in-force ingest-written edge on the
    /// paper.
    pub first_written_at: DateTime<Utc>,
    /// When the ingest ran: the recorded instant, or `first_written_at` for a
    /// derived entry.
    pub ingested_at: DateTime<Utc>,
    /// The `workflows` row the ingest recorded it followed, when the caller
    /// may read that workflow; `None` otherwise, for no workflow, and for a
    /// derived entry.
    pub workflow_id: Option<Uuid>,
    /// `false`: recorded at the ingest; `true`: derived after the fact.
    pub derived: bool,
}

/// One row of migration 366's reader, as it answers the calling session.
#[derive(Debug, Clone, sqlx::FromRow)]
struct RecordedIngest {
    ingested_by: Uuid,
    human_id: Option<Uuid>,
    workflow_id: Option<Uuid>,
    ingested_at: DateTime<Utc>,
    snapshot_id: Option<Uuid>,
    model: Option<String>,
    prompt_hash: Option<String>,
    started_at: Option<DateTime<Utc>>,
}

impl RecordedIngest {
    /// The recorded snapshot, when the reader returned it (the gate admitted
    /// the caller and the ingest ran one).
    fn prompt_snapshot(&self) -> Option<PromptSnapshotAt> {
        match (
            self.snapshot_id,
            self.model.as_ref(),
            self.prompt_hash.as_ref(),
            self.started_at,
        ) {
            (Some(snapshot_id), Some(model), Some(prompt_hash), Some(started_at)) => {
                Some(PromptSnapshotAt {
                    snapshot_id,
                    model: model.clone(),
                    prompt_hash: prompt_hash.clone(),
                    started_at,
                })
            }
            _ => None,
        }
    }
}

pub struct AuthoredByRepository;

impl AuthoredByRepository {
    /// The `authored_by` block of claim `claim_id`, filed by `agent_id` at
    /// `created_at`, as `viewer` may see it. `read` must be `viewer`'s own
    /// stamped connection (the record and edge reads run under its row
    /// security, and the snapshot gate reads its session principal). Call it
    /// only for a claim `viewer` has already read.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a read fails, including on a database
    /// without migration 199 (42883).
    pub async fn for_claim(
        read: &mut ScopedRead<'_>,
        viewer: &Viewer,
        claim_id: Uuid,
        agent_id: Uuid,
        created_at: DateTime<Utc>,
        audience: PromptSnapshotAudience,
    ) -> Result<AuthoredBy, DbError> {
        let conn: &mut sqlx::PgConnection = read;

        // Every readable ingest of the claim, from the ingest's own records
        // (never a bare `asserts` edge).
        let ingests = ClaimIngestRepository::for_claim(&mut *conn, viewer, claim_id).await?;

        // The humans: the filer's at `created_at`, each ingester's at its
        // record's time, from the binding record (migration 199).
        let mut asks: Vec<(Uuid, DateTime<Utc>)> = vec![(agent_id, created_at)];
        asks.extend(
            ingests
                .records
                .iter()
                .map(|r| (r.ingested_by, r.recorded_at)),
        );
        let bound: Vec<Option<Uuid>> = Self::bound_at(&mut *conn, &asks).await?;
        let filer_human = bound.first().copied().flatten();

        // The documents: the creator's first, then each other document once,
        // in record order.
        let creator_paper = ingests.creator.as_ref().map(|c| c.paper_id);
        let mut others: Vec<Uuid> = Vec::new();
        for r in &ingests.records {
            if Some(r.paper_id) != creator_paper && !others.contains(&r.paper_id) {
                others.push(r.paper_id);
            }
        }
        let corroborated_by_truncated = others.len() > MAX_PAPERS;
        others.truncate(MAX_PAPERS);
        let mut paper_ids: Vec<Uuid> = creator_paper.into_iter().collect();
        paper_ids.extend(others.iter().copied());
        // Whose authorship rows are read, per document: only the ingests
        // that recorded THIS claim through it (each principal keeps its own
        // rows), the creating ingest first. A principal that ingested the
        // document without recording the claim adds no author to it.
        let creator_key = ingests
            .creator
            .as_ref()
            .map(|c| (c.paper_id, c.ingested_by));
        let mut writers: Vec<(Uuid, Uuid, i32)> = Vec::new();
        for r in &ingests.records {
            let rank = i32::from(Some((r.paper_id, r.ingested_by)) != creator_key);
            if !writers
                .iter()
                .any(|(p, w, _)| *p == r.paper_id && *w == r.ingested_by)
            {
                writers.push((r.paper_id, r.ingested_by, rank));
            }
        }
        // The creating document's primary authors: the ones its ingest
        // recorded when it created the claim, each backed by that ingest's
        // OWN authorship row (never another ingest's row of the same author).
        let mut recorded: Vec<(Uuid, Uuid, Uuid)> = ingests
            .creator
            .as_ref()
            .map(|c| {
                c.authors
                    .iter()
                    .map(|a| (c.paper_id, *a, c.ingested_by))
                    .collect()
            })
            .unwrap_or_default();
        // The operator's replacements of recorded authors: the replacing
        // author stands in the record in place of the one it replaced, on its
        // own replacing row, and names it (`replaces`). The creation record
        // itself is unchanged.
        let mut replaced_by: HashMap<Uuid, Uuid> = HashMap::new();
        if let Some(c) = ingests.creator.as_ref() {
            let paper_writers: Vec<Uuid> = writers
                .iter()
                .filter(|(p, _, _)| *p == c.paper_id)
                .map(|(_, w, _)| *w)
                .collect();
            for r in PaperRepository::recorded_author_replacements_conn(
                &mut *conn,
                viewer,
                c.paper_id,
                c.ingested_by,
                &c.authors,
                &paper_writers,
            )
            .await?
            {
                let entry = (c.paper_id, r.replacing, r.written_by);
                if !recorded.contains(&entry) {
                    recorded.push(entry);
                }
                replaced_by.entry(r.replacing).or_insert(r.replaced);
            }
        }
        // The documents and their authors: two reads, both bounded (at most
        // 1 + MAX_PAPERS documents, at most MAX_PAPER_AUTHORS + 1 authors each;
        // the replacements above are bounded by the creation record).
        type Listing = (PaperRef, Vec<(PaperAuthorListing, bool)>, bool);
        let mut listings: HashMap<Uuid, Listing> = HashMap::new();
        if !paper_ids.is_empty() {
            // Only for a claim the caller can read (the records already
            // require it; the statement says so too).
            let sql = viewer.splice(
                "SELECT p.id, p.doi, p.title FROM papers p \
                  WHERE p.id = ANY($1) \
                    AND EXISTS (SELECT 1 FROM claims ac WHERE ac.id = $2 \
                                /* {VISIBILITY:ac} */)",
                3,
            );
            let mut q = sqlx::query_as::<_, (Uuid, String, Option<String>)>(&sql)
                .bind(&paper_ids)
                .bind(claim_id);
            if let Some(g) = viewer.group_bind() {
                q = q.bind(g);
            }
            let rows = q.fetch_all(&mut *conn).await?;
            let mut authors = PaperRepository::list_authors_bounded(
                &mut *conn,
                viewer,
                &paper_ids,
                i64::try_from(MAX_PAPER_AUTHORS).unwrap_or(i64::MAX),
                &writers,
                &recorded,
            )
            .await?;
            for (id, doi, title) in rows {
                let (listed, truncated) = authors.remove(&id).unwrap_or_default();
                listings.insert(id, (PaperRef { id, doi, title }, listed, truncated));
            }
        }

        // Every name in one read; `agents` is readable by every session.
        // Which author a replacement replaced is the `replaces_author` edge
        // key: it ties the replacing agent to the replaced name-derived
        // node's name, so, as on the edge itself, only a privileged session
        // is shown it (`AgentDisclosureRepository::redact_authored_edges`;
        // never per agent, so its absence marks no one). Every other reader
        // still sees the replacing author in the replaced one's place, so
        // its position can still tell a reader of the record whom it
        // replaced: the gate withholds the edge key, not the replacement.
        if !replaced_by.is_empty()
            && !crate::repos::agent_disclosure::AgentDisclosureRepository::session_is_privileged(
                &mut *conn,
            )
            .await?
        {
            replaced_by.clear();
        }
        let mut wanted: Vec<Uuid> = vec![agent_id];
        wanted.extend(bound.iter().flatten().copied());
        wanted.extend(ingests.records.iter().map(|r| r.ingested_by));
        wanted.extend(replaced_by.values().copied());
        for (_, authors, _) in listings.values() {
            wanted.extend(
                authors
                    .iter()
                    .flat_map(|(a, _)| [a.ingested_by, a.written_by])
                    .flatten(),
            );
        }
        wanted.sort_unstable();
        wanted.dedup();
        let names: HashMap<Uuid, Option<String>> =
            crate::repos::agent_disclosure::AgentDisclosureRepository::names(&mut *conn, &wanted)
                .await?;
        let author_ref = |id: Uuid| AuthorRef {
            id,
            display_name: names.get(&id).cloned().flatten(),
        };

        let prompt_snapshot = Self::snapshot_at(&mut *conn, agent_id, created_at, audience).await?;

        let filer = Filer {
            agent: author_ref(agent_id),
            human: filer_human.filter(|h| *h != agent_id).map(author_ref),
            prompt_snapshot,
        };

        // `creating`: the document whose ingest created the claim, where only
        // the recorded authors, on the creating ingest's own rows, are
        // primary. Every list keeps the listing's position order within
        // itself. Who named a pending author, or added one, is the row's
        // ingest-written marker (`written_by`), the writer the database
        // guard vouches for.
        let authorship = |id: Uuid, creating: bool| -> Option<PaperAuthorship> {
            let (paper, listing, authors_truncated) = listings.get(&id)?;
            let mut out = PaperAuthorship {
                paper: paper.clone(),
                authors: Vec::new(),
                pending_authors: Vec::new(),
                added_authors: Vec::new(),
                authors_truncated: *authors_truncated,
            };
            for (a, in_record) in listing {
                let added = creating && !in_record && !a.pending_countersign;
                let entry = PaperAuthor {
                    id: a.agent_id,
                    display_name: a.display_name.clone(),
                    position: a.position,
                    role: a.role.clone(),
                    affiliations: a.affiliations.clone(),
                    pending_countersign: a.pending_countersign,
                    named_by: if a.pending_countersign {
                        a.written_by.map(author_ref)
                    } else {
                        None
                    },
                    added_by: if added {
                        a.written_by.map(author_ref)
                    } else {
                        None
                    },
                    replaces: if creating && *in_record {
                        replaced_by.get(&a.agent_id).copied().map(author_ref)
                    } else {
                        None
                    },
                };
                if a.pending_countersign {
                    out.pending_authors.push(entry);
                } else if added {
                    out.added_authors.push(entry);
                } else {
                    out.authors.push(entry);
                }
            }
            // The listing puts the recorded authors first; pending authors of
            // both kinds go back into position order (a stable sort keeps the
            // listing's order between equal positions).
            out.pending_authors
                .sort_by_key(|a| (a.position.is_none(), a.position));
            Some(out)
        };

        let corroboration = Corroboration {
            corroborated_by: others
                .iter()
                .filter_map(|id| authorship(*id, false))
                .collect(),
            corroborated_by_truncated,
            ingesters: ingests
                .records
                .iter()
                .zip(bound.iter().skip(1))
                .map(|(r, human): (&ClaimIngestRecord, &Option<Uuid>)| Ingester {
                    agent: author_ref(r.ingested_by),
                    human: human.filter(|h| *h != r.ingested_by).map(author_ref),
                    paper_id: r.paper_id,
                    created_claim: r.created_claim,
                    recorded_at: r.recorded_at,
                })
                .collect(),
            ingesters_truncated: ingests.truncated,
        };

        Ok(match creator_paper.and_then(|id| authorship(id, true)) {
            Some(paper) => AuthoredBy::Literature(LiteratureAuthorship {
                paper,
                ingested_by: filer,
                corroboration,
            }),
            None => AuthoredBy::Agent(AgentAuthorship {
                filer,
                corroboration,
            }),
        })
    }

    /// Each ingest of paper `paper_id` that `viewer` may read
    /// ([`PaperRepository::ingest_principals`]: oldest first, at most
    /// `limit`), with the parts a claim read gives its filer and the ingest
    /// workflow, under `audience` (backlog b7354adc).
    ///
    /// An ingest whose record the walk wrote (migration 366,
    /// [`Self::record_paper_ingest`]) is RECORDED: its human, snapshot and
    /// workflow are the recorded ones, read through 366's reader (which
    /// answers only a session that may read the paper and applies the
    /// snapshot gate itself), and `ingested_at` is the recorded instant. The
    /// record counts only when `ingested_at <= first_written_at`: the record
    /// is written in the transaction of the ingest's first edges, so a record
    /// YOUNGER than the oldest edge the caller reads was written by a later
    /// re-ingest of a paper the principal first ingested before 366, and is
    /// not about that first ingest. The workflow is named only when `viewer`
    /// may read that `workflows` row.
    ///
    /// Every other ingest is DERIVED, as before 366: the parts come from the
    /// reads [`Self::for_claim`] uses, for the pair (principal,
    /// `first_written_at`) in place of (filer, `created_at`): the binding
    /// record (`bound_at`), the snapshot gate (`snapshot_at`) and the
    /// agents' names. So a paper's ingest and a claim of that ingest name the
    /// same human and admit the same callers to the snapshot. No prompt text
    /// is read.
    ///
    /// `conn` must be `viewer`'s own stamped connection: `viewer` decides
    /// which ingests exist for this caller (nothing is resolved for an ingest
    /// whose edges the caller cannot read), and both snapshot gates read the
    /// connection's session principal.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a read fails, including on a database
    /// without migration 199 or 366 (42883).
    pub async fn for_paper_ingests(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        paper_id: Uuid,
        limit: i64,
        audience: PromptSnapshotAudience,
    ) -> Result<Vec<PaperIngest>, DbError> {
        let principals =
            PaperRepository::ingest_principals(&mut *conn, viewer, paper_id, limit).await?;
        if principals.is_empty() {
            return Ok(Vec::new());
        }
        let asks: Vec<(Uuid, DateTime<Utc>)> = principals
            .iter()
            .map(|p| (p.ingested_by, p.first_written_at))
            .collect();
        let agents: Vec<Uuid> = asks.iter().map(|(a, _)| *a).collect();
        let first_at: HashMap<Uuid, DateTime<Utc>> = asks.iter().copied().collect();
        let records: HashMap<Uuid, RecordedIngest> =
            Self::recorded_ingests(&mut *conn, paper_id, &agents, audience)
                .await?
                .into_iter()
                .filter(|r| {
                    first_at
                        .get(&r.ingested_by)
                        .is_some_and(|first| r.ingested_at <= *first)
                })
                .map(|r| (r.ingested_by, r))
                .collect();
        let mut workflows: Vec<Uuid> = records.values().filter_map(|r| r.workflow_id).collect();
        workflows.sort_unstable();
        workflows.dedup();
        let readable_workflows = crate::repos::workflow::WorkflowRepository::readable_ids(
            &mut *conn, viewer, &workflows,
        )
        .await?;
        let bound = Self::bound_at(&mut *conn, &asks).await?;
        let humans: Vec<Option<Uuid>> = asks
            .iter()
            .zip(bound.iter())
            .map(|((agent, _), derived)| match records.get(agent) {
                Some(r) => r.human_id,
                None => *derived,
            })
            .collect();
        let mut wanted = agents.clone();
        wanted.extend(humans.iter().flatten().copied());
        wanted.sort_unstable();
        wanted.dedup();
        let names =
            crate::repos::agent_disclosure::AgentDisclosureRepository::names(&mut *conn, &wanted)
                .await?;
        let author_ref = |id: Uuid| AuthorRef {
            id,
            display_name: names.get(&id).cloned().flatten(),
        };
        let mut out = Vec::with_capacity(asks.len());
        for (i, (agent_id, at)) in asks.iter().enumerate() {
            let human = humans.get(i).copied().flatten();
            let human = human.filter(|h| h != agent_id).map(author_ref);
            out.push(match records.get(agent_id) {
                Some(r) => PaperIngest {
                    ingested_by: Filer {
                        agent: author_ref(*agent_id),
                        human,
                        prompt_snapshot: r.prompt_snapshot(),
                    },
                    first_written_at: *at,
                    ingested_at: r.ingested_at,
                    workflow_id: r.workflow_id.filter(|w| readable_workflows.contains(w)),
                    derived: false,
                },
                None => PaperIngest {
                    ingested_by: Filer {
                        agent: author_ref(*agent_id),
                        human,
                        prompt_snapshot: Self::snapshot_at(&mut *conn, *agent_id, *at, audience)
                            .await?,
                    },
                    first_written_at: *at,
                    ingested_at: *at,
                    workflow_id: None,
                    derived: true,
                },
            });
        }
        Ok(out)
    }

    /// Record the document ingest of paper `paper_id` by `agent_id` (backlog
    /// b7354adc, migration 366's `epigraph_record_paper_ingest`): the human
    /// the agent is bound to now, the prompt snapshot it is running now, the
    /// ingest workflow `workflow_id` it follows (if any) and the instant. The
    /// definer computes the human and the snapshot itself; the caller names
    /// only the paper, the agent, the workflow and the tool. The FIRST record
    /// of a (paper, agent) pair is kept: a re-run records nothing and returns
    /// `false`.
    ///
    /// Call it on the ingest's own transaction, after the paper row, so a
    /// walk that rolls back records nothing and the record's instant is the
    /// instant of the ingest's edges. On a stamped connection `agent_id` must
    /// be the session principal, and the session must read the paper and the
    /// workflow; a bypass session (the operator CLI's maintenance pool) may
    /// name any agent.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the definer refuses (42501: another
    /// principal, or a paper or workflow the session may not read) or the
    /// write fails, including on a database without migration 366 (42883).
    pub async fn record_paper_ingest(
        conn: &mut sqlx::PgConnection,
        paper_id: Uuid,
        agent_id: Uuid,
        workflow_id: Option<Uuid>,
        tool: &str,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT public.epigraph_record_paper_ingest($1, $2, $3, $4)",
        )
        .bind(paper_id)
        .bind(agent_id)
        .bind(workflow_id)
        .bind(tool)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// The ingest records of paper `paper_id` by the agents in `agents`, as
    /// the session of `conn` may see them under `audience`: migration 366's
    /// `epigraph_paper_ingest_records`, which returns nothing to a session
    /// that may not read the paper and nulls the snapshot for a caller the
    /// prompt-history gate refuses. Private; its one caller passes only
    /// principals `PaperRepository::ingest_principals` already listed for the
    /// viewer.
    async fn recorded_ingests(
        conn: &mut sqlx::PgConnection,
        paper_id: Uuid,
        agents: &[Uuid],
        audience: PromptSnapshotAudience,
    ) -> Result<Vec<RecordedIngest>, DbError> {
        Ok(sqlx::query_as::<_, RecordedIngest>(
            "SELECT ingested_by, human_id, workflow_id, ingested_at, snapshot_id, model, \
                    prompt_hash, started_at \
               FROM public.epigraph_paper_ingest_records($1, $2, $3)",
        )
        .bind(paper_id)
        .bind(agents)
        .bind(audience.is_open())
        .fetch_all(&mut *conn)
        .await?)
    }

    /// The human each agent of `asks` was bound to at its instant (migration
    /// 199's `epigraph_operator_bound_at`), in the order of `asks`.
    async fn bound_at(
        conn: &mut sqlx::PgConnection,
        asks: &[(Uuid, DateTime<Utc>)],
    ) -> Result<Vec<Option<Uuid>>, DbError> {
        Ok(sqlx::query_as::<_, (i64, Option<Uuid>)>(
            "SELECT u.n, public.epigraph_operator_bound_at(u.a, u.t) \
               FROM unnest($1::uuid[], $2::timestamptz[]) WITH ORDINALITY AS u(a, t, n) \
              ORDER BY u.n",
        )
        .bind(asks.iter().map(|(a, _)| *a).collect::<Vec<Uuid>>())
        .bind(asks.iter().map(|(_, t)| *t).collect::<Vec<DateTime<Utc>>>())
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|(_, h)| h)
        .collect())
    }

    /// The prompt snapshot `agent_id` was running at `at`, as the session of
    /// `conn` may see it under `audience`: migration 199's
    /// `epigraph_agent_prompt_snapshot_at`, the ONE spelling of the snapshot
    /// gate for every caller that shows a snapshot to a reader. `None` both
    /// when no snapshot was active and when the caller is not in the audience.
    ///
    /// The one other caller of the definer is
    /// `AgentRepository::run_token_principal_pool`, which passes
    /// `p_open = true` (NOT [`crate::PROMPT_SNAPSHOT_AUDIENCE`]): the
    /// pre-authentication run-token grant reads only the attested MODEL and
    /// never returns it. A change to the audience ruling must re-check it.
    async fn snapshot_at(
        conn: &mut sqlx::PgConnection,
        agent_id: Uuid,
        at: DateTime<Utc>,
        audience: PromptSnapshotAudience,
    ) -> Result<Option<PromptSnapshotAt>, DbError> {
        Ok(sqlx::query_as::<_, (Uuid, String, String, DateTime<Utc>)>(
            "SELECT snapshot_id, model, prompt_hash, started_at \
                   FROM public.epigraph_agent_prompt_snapshot_at($1, $2, $3)",
        )
        .bind(agent_id)
        .bind(at)
        .bind(audience.is_open())
        .fetch_optional(&mut *conn)
        .await?
        .map(
            |(snapshot_id, model, prompt_hash, started_at)| PromptSnapshotAt {
                snapshot_id,
                model,
                prompt_hash,
                started_at,
            },
        ))
    }
}
