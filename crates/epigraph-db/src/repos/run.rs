//! Runs: `experiments` rows whose conditions, people and outcome are recorded
//! as revisions (migration 494, backlog 4e639884).
//!
//! The row holds the CURRENT values. Each revision is also one append-only
//! `provenance_log` row (record type `experiment`, action `revise`) holding the
//! whole record, its digest and the signature over it, written in the same
//! transaction; the database refuses a revision whose record is missing.
//!
//! # The record and its digest
//!
//! `{"revision", "previous_hash", "reason", "author", "signer_id",
//!   "run": {"hypothesis_id", "kind", "parent_run_id"},
//!   "fields": {"conditions", "operator_agent_ids", "controller_agent_id",
//!              "outcome", "outcome_details"}}`
//!
//! [`revision_digest`] hashes the record as the database renders it
//! (`jsonb::text`), not as this process would: a number is stored as a decimal
//! and need not come back as the float it was sent as. `previous_hash` chains
//! the revisions of one run.
//!
//! # What reading the chain shows, and what it cannot
//!
//! [`RunRepository::revisions_conn`] answers the records together with a
//! [`RunChain`]: whether each record names the one before it, whether any
//! revision up to the run's own is one the reader does not see, and whether a
//! record lies past it. A broken chain never hides a record: the reader gets
//! all of them and what is wrong.
//!
//! `unbroken` means that the numbers and the links fit together, and no more:
//!
//! * without signatures it does not show that the records were not all
//!   rewritten, each digest and the run's own with them;
//! * it cannot see that the last records, any number of them or all, were
//!   removed and the run's row set back with them: what is left is a whole,
//!   shorter chain.
//!
//! Only a copy of a digest kept elsewhere shows either. Nor can it tell a
//! record that is missing from one this reader may not read.
//!
//! The status, the times, the protocol and the methods are NOT in the record;
//! they still change on their own.

use crate::errors::DbError;
use crate::repos::edge_signature::{signer_keys_conn, EdgeSigningKey};
use crate::repos::provenance::{ProvenanceRepository, AUTO_POLICY_AUTHORIZER_ID};
use crate::repos::write_record::WriteCredential;
use crate::visibility::Viewer;
use chrono::{DateTime, Utc};
use epigraph_crypto::{ContentHasher, SignatureVerifier, SignedEntity, HASH_SIZE};
use serde_json::{json, Value};
use sqlx::FromRow;
use tracing::instrument;
use uuid::Uuid;

/// What `experiments.kind` admits (`experiments_kind_check`, migration 494).
pub const RUN_KINDS: &[&str] = &[
    "experiment",
    "measurement",
    "synthesis",
    "simulation",
    "analysis",
    "campaign",
];

const RECORD_TYPE: &str = "experiment";
const REVISE: &str = "revise";
const DIGEST_DOMAIN: &[u8] = b"epigraph-run-revision-v1:";

/// The columns a revision covers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunFields {
    pub conditions: Option<Value>,
    pub operator_agent_ids: Option<Vec<Uuid>>,
    pub controller_agent_id: Option<Uuid>,
    pub outcome: Option<String>,
    pub outcome_details: Option<Value>,
}

impl RunFields {
    fn to_record(&self) -> Value {
        json!({
            "conditions": self.conditions,
            "operator_agent_ids": self.operator_agent_ids,
            "controller_agent_id": self.controller_agent_id,
            "outcome": self.outcome,
            "outcome_details": self.outcome_details,
        })
    }
}

/// A run to create. What it names never changes afterwards.
#[derive(Debug, Clone, Copy)]
pub struct NewRun<'a> {
    pub hypothesis_id: Option<Uuid>,
    pub kind: &'a str,
    pub parent_run_id: Option<Uuid>,
    pub idempotency_key: Option<&'a str>,
    /// The run's own `(owner group, visibility)`, required without a
    /// hypothesis. With one, the hypothesis decides and this is ignored.
    pub tenancy: Option<(Uuid, &'a str)>,
}

/// Who records a revision, why, and with what.
#[derive(Debug, Clone, Copy)]
pub struct RunRecording<'a> {
    pub author: Uuid,
    pub reason: Option<&'a str>,
    /// `None` records the revision unsigned.
    pub key: Option<EdgeSigningKey<'a>>,
    pub credential: WriteCredential<'a>,
}

/// One run as a viewer reads it.
#[derive(Debug, Clone, FromRow)]
pub struct RunRow {
    pub id: Uuid,
    pub hypothesis_id: Option<Uuid>,
    pub created_by: Uuid,
    pub kind: String,
    /// The parent, when the viewer reads it.
    pub parent_run_id: Option<Uuid>,
    /// There is a parent this viewer does not read.
    pub parent_withheld: bool,
    pub idempotency_key: Option<String>,
    pub conditions: Option<Value>,
    pub operator_agent_ids: Option<Vec<Uuid>>,
    pub controller_agent_id: Option<Uuid>,
    pub outcome: Option<String>,
    pub outcome_details: Option<Value>,
    pub status: String,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub owner_group_id: Uuid,
    pub visibility: String,
    pub revision: i32,
    pub revision_hash: Option<Vec<u8>>,
}

impl RunRow {
    /// The columns a revision covers, as they stand.
    #[must_use]
    pub fn fields(&self) -> RunFields {
        RunFields {
            conditions: self.conditions.clone(),
            operator_agent_ids: self.operator_agent_ids.clone(),
            controller_agent_id: self.controller_agent_id,
            outcome: self.outcome.clone(),
            outcome_details: self.outcome_details.clone(),
        }
    }
}

/// What became of a request to create a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreatedRun {
    Created(Uuid),
    /// The owner group's run with this key was created by the same author from
    /// the same request. Nothing was written.
    Replayed(Uuid),
    /// The owner group's run with this key is another one. Nothing was written.
    KeyTaken(Uuid),
}

/// What became of a request to revise a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisedRun {
    /// The revision now current.
    Revised(i32),
    /// The run is at this revision, not at the expected one. Nothing was
    /// written.
    Stale(i32),
}

/// One recorded revision, and what checking it found.
#[derive(Debug, Clone)]
pub struct RunRevision {
    pub revision: i32,
    pub recorded_at: DateTime<Utc>,
    /// The record as the database renders it: what the digest covers.
    pub record_text: String,
    pub record: Value,
    pub content_hash: Vec<u8>,
    pub signature: Option<Vec<u8>>,
    pub signer_id: Option<Uuid>,
    /// The digest of the record is `content_hash`.
    pub content_matches: bool,
    /// The signature verifies over `content_hash` under a key of `signer_id`
    /// admitted when the revision was recorded. `false` when unsigned.
    pub signature_valid: bool,
    /// For the current revision: the run's own columns are what it recorded.
    pub matches_run: Option<bool>,
}

/// What is wrong at one revision of a run's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainFault {
    /// The record does not name the digest of the record before it; or it is
    /// the first and names one.
    PreviousHash,
    /// The run is not at this revision yet.
    PastTheRun,
    /// The run is at this revision and holds another digest.
    NotTheRunsHash,
}

impl ChainFault {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreviousHash => "previous_hash_mismatch",
            Self::PastTheRun => "past_the_run_revision",
            Self::NotTheRunsHash => "not_the_run_revision_hash",
        }
    }
}

/// The links between a run's records, over every record the reader sees,
/// whatever page of them was asked for. It says nothing about a record's own
/// content or signature ([`RunRevision`] does), nor that no record was rewritten
/// or removed (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunChain {
    /// The run's revision when the chain was read.
    pub revision: i32,
    /// `(revision, what is wrong)`, in order.
    pub faults: Vec<(i32, ChainFault)>,
    /// The revisions, as inclusive ranges, that the run counts and this reader
    /// sees no record of: missing, or withheld from this reader.
    pub unseen: Vec<(i32, i32)>,
}

impl RunChain {
    /// `broken` with a fault, else `incomplete` with an unseen revision, else
    /// `unbroken`.
    #[must_use]
    pub fn status(&self) -> &'static str {
        if !self.faults.is_empty() {
            "broken"
        } else if !self.unseen.is_empty() {
            "incomplete"
        } else {
            "unbroken"
        }
    }
}

/// One record's place in the chain.
#[derive(Debug, Clone)]
struct Link {
    revision: i32,
    content_hash: Vec<u8>,
    previous_hash: Option<String>,
}

/// Check `links`, ordered by revision (one record a revision: the unique index
/// of migration 494), against the run they belong to.
fn check_chain(revision: i32, revision_hash: Option<&[u8]>, links: &[Link]) -> RunChain {
    let mut faults = Vec::new();
    let mut unseen = Vec::new();
    let mut before: Option<&Link> = None;
    for link in links {
        let at = link.revision;
        let last = before.map_or(0, |b| b.revision);
        if at - last > 1 {
            // Its predecessor is unseen: `previous_hash` cannot be compared,
            // but only a first record may name none.
            if last < revision {
                unseen.push((last + 1, revision.min(at - 1)));
            }
            if link.previous_hash.is_none() {
                faults.push((at, ChainFault::PreviousHash));
            }
        } else if link.previous_hash != before.map(|b| hex::encode(&b.content_hash)) {
            faults.push((at, ChainFault::PreviousHash));
        }
        if at > revision {
            faults.push((at, ChainFault::PastTheRun));
        } else if at == revision && revision_hash != Some(link.content_hash.as_slice()) {
            faults.push((at, ChainFault::NotTheRunsHash));
        }
        before = Some(link);
    }
    let last = before.map_or(0, |b| b.revision);
    if last < revision {
        unseen.push((last + 1, revision));
    }
    RunChain {
        revision,
        faults,
        unseen,
    }
}

/// The digest of a run's revision: BLAKE3 over a domain, the run's id and the
/// record as the database renders it.
#[must_use]
pub fn revision_digest(run_id: Uuid, record_text: &str) -> [u8; HASH_SIZE] {
    let mut bytes = DIGEST_DOMAIN.to_vec();
    bytes.extend_from_slice(run_id.as_bytes());
    bytes.extend_from_slice(record_text.as_bytes());
    ContentHasher::hash(&bytes)
}

/// The record's `run` object.
fn identity(hypothesis_id: Option<Uuid>, kind: &str, parent_run_id: Option<Uuid>) -> Value {
    json!({
        "hypothesis_id": hypothesis_id,
        "kind": kind,
        "parent_run_id": parent_run_id,
    })
}

/// A sealed revision: ready to be stored on the row and in the ledger.
struct Sealed {
    record: Value,
    digest: [u8; HASH_SIZE],
    signature: Option<[u8; 64]>,
}

async fn seal(
    conn: &mut sqlx::PgConnection,
    run_id: Uuid,
    revision: i32,
    previous_hash: Option<&[u8]>,
    run: Value,
    fields: &RunFields,
    by: &RunRecording<'_>,
) -> Result<Sealed, DbError> {
    let record = json!({
        "revision": revision,
        "previous_hash": previous_hash.map(hex::encode),
        "reason": by.reason,
        "author": by.author,
        "signer_id": by.key.map(|k| k.signer_id),
        "run": run,
        "fields": fields.to_record(),
    });
    let text: String = sqlx::query_scalar("SELECT ($1::jsonb)::text")
        .bind(&record)
        .fetch_one(&mut *conn)
        .await?;
    let digest = revision_digest(run_id, &text);
    let signature = by
        .key
        .map(|k| k.signer.sign_entity(SignedEntity::Run, &digest));
    Ok(Sealed {
        record,
        digest,
        signature,
    })
}

async fn append(
    conn: &mut sqlx::PgConnection,
    run_id: Uuid,
    sealed: &Sealed,
    by: &RunRecording<'_>,
) -> Result<(), DbError> {
    ProvenanceRepository::append_conn(
        conn,
        RECORD_TYPE,
        run_id,
        REVISE,
        by.credential.client_id,
        by.credential.principal_id,
        &[AUTO_POLICY_AUTHORIZER_ID],
        "auto_policy",
        &sealed.digest,
        sealed.signature.as_ref().map_or(&[][..], |s| &s[..]),
        by.credential.token_jti,
        by.credential.scopes,
        Some(&sealed.record),
    )
    .await
    .map(|_| ())
}

/// The columns of a [`RunRow`]. The parent is a run of its own: its id is shown
/// only when the viewer reads it.
const RUN_COLUMNS: &str = "e.id, e.hypothesis_id, e.created_by, e.kind, \
     (SELECT p.id FROM experiments p \
       WHERE p.id = e.parent_run_id /* {VISIBILITY:p} */) AS parent_run_id, \
     (e.parent_run_id IS NOT NULL AND NOT EXISTS ( \
        SELECT 1 FROM experiments p \
         WHERE p.id = e.parent_run_id /* {VISIBILITY:p} */)) AS parent_withheld, \
     e.idempotency_key, e.conditions, e.operator_agent_ids, e.controller_agent_id, \
     e.outcome, e.outcome_details, e.status::text AS status, e.started_at, e.completed_at, \
     e.created_at, e.owner_group_id, e.visibility::text AS visibility, e.revision, \
     e.revision_hash";

pub struct RunRepository;

impl RunRepository {
    /// Create a run at revision 1, with the record of that revision, on the
    /// caller's transaction.
    ///
    /// With an idempotency key the owner group already uses, nothing is
    /// written: the existing run is a replay when its first revision recorded
    /// the same author, run and fields.
    ///
    /// # Errors
    /// When the database refuses a write: `DbError::ForeignKeyViolation` for a
    /// hypothesis or parent that names nothing the session reads,
    /// `DbError::QueryFailed` with `42501` for a group it may not write.
    #[instrument(skip(conn, run, fields, by))]
    pub async fn create_conn(
        conn: &mut sqlx::PgConnection,
        run: &NewRun<'_>,
        fields: &RunFields,
        by: &RunRecording<'_>,
    ) -> Result<CreatedRun, DbError> {
        let id = Uuid::new_v4();
        let what = identity(run.hypothesis_id, run.kind, run.parent_run_id);
        let sealed = seal(&mut *conn, id, 1, None, what.clone(), fields, by).await?;
        let inserted: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO experiments \
                (id, hypothesis_id, created_by, kind, parent_run_id, idempotency_key, \
                 owner_group_id, visibility, conditions, operator_agent_ids, \
                 controller_agent_id, outcome, outcome_details, revision, revision_hash, \
                 revision_signature, revision_signer_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 1, $14, $15, $16) \
             ON CONFLICT (owner_group_id, idempotency_key) WHERE idempotency_key IS NOT NULL \
             DO NOTHING \
             RETURNING id",
        )
        .bind(id)
        .bind(run.hypothesis_id)
        .bind(by.author)
        .bind(run.kind)
        .bind(run.parent_run_id)
        .bind(run.idempotency_key)
        .bind(run.tenancy.map(|t| t.0))
        .bind(run.tenancy.map(|t| t.1))
        .bind(&fields.conditions)
        .bind(&fields.operator_agent_ids)
        .bind(fields.controller_agent_id)
        .bind(&fields.outcome)
        .bind(&fields.outcome_details)
        .bind(sealed.digest.as_slice())
        .bind(sealed.signature.as_ref().map(|s| s.as_slice()))
        .bind(by.key.map(|k| k.signer_id))
        .fetch_optional(&mut *conn)
        .await?;
        if inserted.is_some() {
            append(&mut *conn, id, &sealed, by).await?;
            return Ok(CreatedRun::Created(id));
        }
        // The key is taken in the group the run would have been owned by. The
        // comparison is `jsonb`'s, so a number is equal however it was spelled.
        let (existing, same): (Uuid, bool) = sqlx::query_as(
            "SELECT x.id, EXISTS ( \
                        SELECT 1 FROM provenance_log l \
                         WHERE l.record_type = 'experiment' AND l.record_id = x.id \
                           AND (l.patch_payload ->> 'revision')::integer = 1 \
                           AND l.patch_payload ->> 'author' = $4 \
                           AND l.patch_payload -> 'run' = $5 \
                           AND l.patch_payload -> 'fields' = $6) \
               FROM experiments x \
              WHERE x.idempotency_key = $1 \
                AND x.owner_group_id = CASE WHEN $3::uuid IS NULL THEN $2::uuid \
                    ELSE (SELECT c.owner_group_id FROM claims c WHERE c.id = $3) END",
        )
        .bind(run.idempotency_key)
        .bind(run.tenancy.map(|t| t.0))
        .bind(run.hypothesis_id)
        .bind(by.author.to_string())
        .bind(&what)
        .bind(fields.to_record())
        .fetch_one(&mut *conn)
        .await?;
        Ok(if same {
            CreatedRun::Replayed(existing)
        } else {
            CreatedRun::KeyTaken(existing)
        })
    }

    /// Record the next revision of run `id`: `change` gives the new fields from
    /// the current ones. The row is locked first, so of two concurrent callers
    /// naming the same `expected_revision` one is answered
    /// [`RevisedRun::Stale`]. `None` when there is no such run for this session.
    ///
    /// A run at revision 0 (created by the experiment loop) takes revision 1:
    /// it had nothing to record before.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` when the database refuses the write.
    #[instrument(skip(conn, change, by))]
    pub async fn revise_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        expected_revision: i32,
        change: impl FnOnce(RunFields) -> RunFields + Send,
        by: &RunRecording<'_>,
    ) -> Result<Option<RevisedRun>, DbError> {
        #[derive(FromRow)]
        struct Locked {
            hypothesis_id: Option<Uuid>,
            kind: String,
            parent_run_id: Option<Uuid>,
            conditions: Option<Value>,
            operator_agent_ids: Option<Vec<Uuid>>,
            controller_agent_id: Option<Uuid>,
            outcome: Option<String>,
            outcome_details: Option<Value>,
            revision: i32,
            revision_hash: Option<Vec<u8>>,
        }
        let Some(now) = sqlx::query_as::<_, Locked>(
            "SELECT hypothesis_id, kind, parent_run_id, conditions, operator_agent_ids, \
                    controller_agent_id, outcome, outcome_details, revision, revision_hash \
               FROM experiments WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?
        else {
            return Ok(None);
        };
        if now.revision != expected_revision {
            return Ok(Some(RevisedRun::Stale(now.revision)));
        }
        let fields = change(RunFields {
            conditions: now.conditions,
            operator_agent_ids: now.operator_agent_ids,
            controller_agent_id: now.controller_agent_id,
            outcome: now.outcome,
            outcome_details: now.outcome_details,
        });
        let next = now.revision + 1;
        let sealed = seal(
            &mut *conn,
            id,
            next,
            now.revision_hash.as_deref(),
            identity(now.hypothesis_id, &now.kind, now.parent_run_id),
            &fields,
            by,
        )
        .await?;
        let written = sqlx::query(
            "UPDATE experiments \
                SET conditions = $2, operator_agent_ids = $3, controller_agent_id = $4, \
                    outcome = $5, outcome_details = $6, revision = $7, revision_hash = $8, \
                    revision_signature = $9, revision_signer_id = $10 \
              WHERE id = $1",
        )
        .bind(id)
        .bind(&fields.conditions)
        .bind(&fields.operator_agent_ids)
        .bind(fields.controller_agent_id)
        .bind(&fields.outcome)
        .bind(&fields.outcome_details)
        .bind(next)
        .bind(sealed.digest.as_slice())
        .bind(sealed.signature.as_ref().map(|s| s.as_slice()))
        .bind(by.key.map(|k| k.signer_id))
        .execute(&mut *conn)
        .await?;
        if written.rows_affected() != 1 {
            return Err(DbError::WriteRefused {
                entity: "run".into(),
                id,
                action: "revise".into(),
            });
        }
        append(&mut *conn, id, &sealed, by).await?;
        Ok(Some(RevisedRun::Revised(next)))
    }

    /// Run `id`, when `viewer` reads it.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn get<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        id: Uuid,
    ) -> Result<Option<RunRow>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT {RUN_COLUMNS} FROM experiments e \
                  WHERE e.id = $1 /* {{VISIBILITY:e}} */"
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, RunRow>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// The runs directly under `parent` that `viewer` reads, oldest first. The
    /// caller decides first whether the viewer reads the parent.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn children<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        parent: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<RunRow>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT {RUN_COLUMNS} FROM experiments e \
                  WHERE e.parent_run_id = $1 /* {{VISIBILITY:e}} */ \
                  ORDER BY e.created_at, e.id LIMIT $2 OFFSET $3"
            ),
            4,
        );
        let mut q = sqlx::query_as::<_, RunRow>(&sql)
            .bind(parent)
            .bind(limit)
            .bind(offset);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The recorded revisions of run `id` after revision `after` that `viewer`
    /// reads, oldest first, each checked, and the chain of ALL the revisions
    /// the viewer reads, whatever the page ([`RunChain`]; the module docs say
    /// what it cannot see). `None` in place of the chain when the viewer does
    /// not read the run.
    ///
    /// A revision recorded while the run was private stays with its group when
    /// the run is published (migration 457), so a reader may see fewer
    /// revisions than the run's `revision` counts.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if a query fails.
    #[instrument(skip(conn, viewer))]
    pub async fn revisions_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        id: Uuid,
        after: i32,
        limit: i64,
    ) -> Result<(Vec<RunRevision>, Option<RunChain>), DbError> {
        // One statement, so the run and its records are of one moment.
        #[derive(FromRow)]
        struct ChainRow {
            run_revision: i32,
            run_hash: Option<Vec<u8>>,
            revision: Option<i32>,
            content_hash: Option<Vec<u8>>,
            previous_hash: Option<String>,
        }
        let sql = viewer.splice(
            "SELECT x.revision AS run_revision, x.revision_hash AS run_hash, \
                    (l.patch_payload ->> 'revision')::integer AS revision, l.content_hash, \
                    l.patch_payload ->> 'previous_hash' AS previous_hash \
               FROM experiments x \
               LEFT JOIN provenance_log l \
                 ON l.record_type = 'experiment' AND l.record_id = x.id \
                AND (l.patch_payload ->> 'revision')::integer > 0 /* {VISIBILITY:l} */ \
              WHERE x.id = $1 /* {VISIBILITY:x} */ \
              ORDER BY 3",
            2,
        );
        let mut q = sqlx::query_as::<_, ChainRow>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(&mut *conn).await?;
        let run = rows.first().map(|r| (r.run_revision, r.run_hash.clone()));
        let links: Vec<Link> = rows
            .into_iter()
            .filter_map(|r| {
                Some(Link {
                    revision: r.revision?,
                    content_hash: r.content_hash?,
                    previous_hash: r.previous_hash,
                })
            })
            .collect();
        let chain = run.map(|(revision, hash)| check_chain(revision, hash.as_deref(), &links));

        #[derive(FromRow)]
        struct Row {
            revision: i32,
            created_at: DateTime<Utc>,
            record_text: String,
            record: Value,
            content_hash: Vec<u8>,
            provenance_sig: Vec<u8>,
            matches_run: Option<bool>,
        }
        let sql = viewer.splice(
            "SELECT (l.patch_payload ->> 'revision')::integer AS revision, l.created_at, \
                    l.patch_payload::text AS record_text, l.patch_payload AS record, \
                    l.content_hash, l.provenance_sig, \
                    CASE WHEN (l.patch_payload ->> 'revision')::integer = x.revision THEN \
                        l.content_hash = x.revision_hash \
                        AND l.patch_payload -> 'run' = jsonb_build_object( \
                            'hypothesis_id', x.hypothesis_id, 'kind', x.kind, \
                            'parent_run_id', x.parent_run_id) \
                        AND l.patch_payload -> 'fields' = jsonb_build_object( \
                            'conditions', x.conditions, \
                            'operator_agent_ids', x.operator_agent_ids, \
                            'controller_agent_id', x.controller_agent_id, \
                            'outcome', x.outcome, 'outcome_details', x.outcome_details) \
                    END AS matches_run \
               FROM provenance_log l JOIN experiments x ON x.id = l.record_id \
              WHERE l.record_type = 'experiment' AND l.record_id = $1 \
                AND (l.patch_payload ->> 'revision')::integer > $2 \
                /* {VISIBILITY:l} */ /* {VISIBILITY:x} */ \
              ORDER BY 1 LIMIT $3",
            4,
        );
        let mut q = sqlx::query_as::<_, Row>(&sql)
            .bind(id)
            .bind(after)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(&mut *conn).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let digest = revision_digest(id, &r.record_text);
            let content_matches = digest.as_slice() == r.content_hash.as_slice();
            let signer_id = r.record["signer_id"]
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok());
            let signature = (!r.provenance_sig.is_empty()).then_some(r.provenance_sig);
            let mut signature_valid = false;
            if let (Some(signer), Some(sig), Ok(hash)) = (
                signer_id,
                signature
                    .as_deref()
                    .and_then(|s| <[u8; 64]>::try_from(s).ok()),
                <[u8; HASH_SIZE]>::try_from(r.content_hash.as_slice()),
            ) {
                let message = epigraph_crypto::signing_message(SignedEntity::Run, &hash);
                signature_valid = signer_keys_conn(&mut *conn, signer, r.created_at)
                    .await?
                    .admitted
                    .iter()
                    .any(|(key, _)| {
                        SignatureVerifier::verify(key, &message, &sig).unwrap_or(false)
                    });
            }
            out.push(RunRevision {
                revision: r.revision,
                recorded_at: r.created_at,
                record_text: r.record_text,
                record: r.record,
                content_hash: r.content_hash,
                signature,
                signer_id,
                content_matches,
                signature_valid,
                matches_run: r.matches_run,
            });
        }
        Ok((out, chain))
    }

    /// Which of `ids` name no agent.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(executor))]
    pub async fn unknown_agents<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT i FROM unnest($1::uuid[]) AS i \
              WHERE NOT EXISTS (SELECT 1 FROM agents a WHERE a.id = i)",
        )
        .bind(ids)
        .fetch_all(executor)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::{check_chain, ChainFault, Link};

    /// A whole chain of `n` records; record `i` has the digest `[i; 32]`.
    fn chain(n: u8) -> Vec<Link> {
        (1..=n)
            .map(|i| Link {
                revision: i32::from(i),
                content_hash: vec![i; 32],
                previous_hash: (i > 1).then(|| hex::encode([i - 1; 32])),
            })
            .collect()
    }

    /// Every run length up to 6 and every subset of its records a reader may
    /// see: never broken, and unseen exactly where a record is not shown.
    #[test]
    fn a_reader_who_sees_fewer_records_is_told_which_and_never_broken() {
        for n in 0..=6_u8 {
            for seen in 0..(1_u32 << n) {
                let shown = |r: i32| seen & (1 << (r - 1)) != 0;
                let links: Vec<Link> = chain(n).into_iter().filter(|l| shown(l.revision)).collect();
                let hash = [n; 32];
                let got = check_chain(i32::from(n), (n > 0).then_some(&hash[..]), &links);
                let unseen: Vec<i32> = got.unseen.iter().flat_map(|&(a, b)| a..=b).collect();
                let want: Vec<i32> = (1..=i32::from(n)).filter(|r| !shown(*r)).collect();
                assert_eq!(unseen, want, "{n} records, shown {seen:b}");
                assert_eq!(got.faults, vec![], "{n} records, shown {seen:b}");
                let status = if want.is_empty() {
                    "unbroken"
                } else {
                    "incomplete"
                };
                assert_eq!(got.status(), status);
            }
        }
    }

    #[test]
    fn each_fault_is_found_at_its_revision() {
        use ChainFault::{NotTheRunsHash, PastTheRun, PreviousHash};
        let head = [3_u8; 32];
        let faults = |revision, links: &[Link]| check_chain(revision, Some(&head), links).faults;

        let mut altered = chain(3);
        altered[1].content_hash = vec![9; 32];
        assert_eq!(faults(3, &altered), vec![(3, PreviousHash)]);

        let mut first = chain(3);
        first[0].previous_hash = Some("00".into());
        assert_eq!(faults(3, &first), vec![(1, PreviousHash)]);

        let mut unnamed = chain(3);
        unnamed[2].previous_hash = None;
        assert_eq!(faults(3, &unnamed), vec![(3, PreviousHash)]);
        unnamed.remove(1);
        assert_eq!(faults(3, &unnamed), vec![(3, PreviousHash)]);

        assert_eq!(
            faults(2, &chain(3)),
            vec![(2, NotTheRunsHash), (3, PastTheRun)]
        );
        assert_eq!(
            check_chain(0, None, &chain(1)).faults,
            vec![(1, PastTheRun)]
        );
        assert_eq!(
            check_chain(3, None, &chain(3)).faults,
            vec![(3, NotTheRunsHash)]
        );
    }

    /// A break outranks a gap, and a gap ends at the run's own revision.
    #[test]
    fn a_chain_with_a_fault_and_a_gap_is_broken_and_still_lists_the_gap() {
        use ChainFault::{PastTheRun, PreviousHash};
        let mut links = chain(6);
        links[4].previous_hash = Some("00".into());
        links.remove(1);
        let got = check_chain(6, Some(&[6; 32]), &links);
        assert_eq!(got.faults, vec![(5, PreviousHash)]);
        assert_eq!(got.unseen, vec![(2, 2)]);
        assert_eq!(got.status(), "broken");

        // Records 1 and 6 of a run at 3: 4 and 5 are not the run's.
        let links = [chain(1).remove(0), chain(6).remove(5)];
        let got = check_chain(3, Some(&[3; 32]), &links);
        assert_eq!(got.unseen, vec![(2, 3)]);
        assert_eq!(got.faults, vec![(6, PastTheRun)]);
        assert_eq!(got.status(), "broken");
    }

    /// The documented limit: removed last records with the run set back, one,
    /// some or all.
    #[test]
    fn removed_last_records_of_a_run_set_back_are_not_seen() {
        for left in 0..=2_u8 {
            let head = [left; 32];
            let got = check_chain(
                i32::from(left),
                (left > 0).then_some(&head[..]),
                &chain(left),
            );
            assert_eq!(got.status(), "unbroken", "{left} left");
        }
    }
}
