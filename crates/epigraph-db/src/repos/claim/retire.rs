//! `ClaimRepository`'s retire family: supersession (`supersede*`, the
//! `_conn` edge migrations that follow a retired claim to its successor, and
//! the edge-migration statements they run, `migrate_superseded_edges` with
//! its twin probe `live_duplicate_on_destination_sql`), the actor and tool a
//! supersession records, and deprecation (`deprecate_claim*` and the
//! workflow-deprecation retire and revive). The helpers shared with the dedup
//! and consolidate paths (`require_privileged_session`,
//! `lock_repoint_destination`, `non_public_frozen_relationships`,
//! `canonical_chain`) stay in `mod.rs`.

use super::*;

/// Refuse to supersede `claim` with a plaintext successor while it is current
/// and sealed: a sealed claim is superseded only by an encrypted successor, and
/// no act that calls this (`supersede_act_conn`, `evolve_step_conn`, a merging
/// `consolidate_act_conn`) stores one.
///
/// Runs under the claim's row lock and as its own statement: a seal locks the
/// claim before it writes its row
/// (`PrivatizationRepository::seal_claims_conn`), so one that committed first
/// is seen here and one that comes later waits for the act. A claim that is
/// not current is left to the act, which says so.
///
/// Sealed means a `claim_encryption` row, or the body a seal leaves
/// (`privatization::seal_content_sentinel`). Row security shows the row only to
/// the sealing group's members, and a claim that changed owner after its seal
/// (a plan that reassigns another group's private claim) is written by a group
/// that may not see it; the body says it is sealed to every writer.
///
/// "Unseal it first" is said only where the ciphertext row is seen. A
/// resolution whose words went with a sealed claim's (migration 471) carries
/// the sealed body and no ciphertext, and cannot be unsealed.
///
/// # Errors
/// `DbError::Refused` of kind `State`, its message opening with `SEAL01`.
pub(super) async fn refuse_sealed_predecessor(
    conn: &mut sqlx::PgConnection,
    claim: Uuid,
) -> Result<(), DbError> {
    let sealed: Option<(bool, bool)> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read guards the mutation it precedes, not a disclosure to a caller.
        SELECT c.content = $2,
               EXISTS (SELECT 1 FROM claim_encryption e WHERE e.claim_id = c.id)
          FROM claims c WHERE c.id = $1 AND c.is_current"#,
    )
    .bind(claim)
    .bind(crate::repos::privatization::seal_content_sentinel(claim))
    .fetch_optional(&mut *conn)
    .await?;
    let advice = match sealed {
        Some((_, true)) => "; unseal it first",
        Some((true, false)) => "",
        Some((false, false)) | None => return Ok(()),
    };
    Err(DbError::Refused {
        kind: crate::RefusalKind::State,
        message: format!(
            "SEAL01: claim {claim} is sealed, and a sealed claim is superseded only by an \
             encrypted successor{advice}"
        ),
    })
}

/// Refuse to supersede or consolidate a claim that is not committed
/// (migration 417): the successor, or the merged claim, would be live and so
/// take the place of the review. The first of `claims`, in id order, that is
/// current and waits for review or was rejected is named.
///
/// Called by every act that supersedes a claim (`supersede_act_conn`,
/// `evolve_step_conn` with `supersedes`), by `consolidate_act_conn` in both its
/// modes, and by `lock_dedup_sources_conn` for the mode that marks duplicates.
/// It runs under the claims' row locks, as its own statement, so a decision
/// that committed first is seen and one that comes later waits for the act. A
/// claim that is not current is left to the act, which says so.
///
/// # Errors
/// `DbError::Refused` of kind `State`: [`DbError::waiting_candidate`] for a
/// waiting claim, and for a rejected one a text naming it.
pub(super) async fn refuse_uncommitted_claims(
    conn: &mut sqlx::PgConnection,
    claims: &[Uuid],
) -> Result<(), DbError> {
    let uncommitted: Option<(Uuid, bool)> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read guards the mutation it precedes, not a disclosure to a caller.
        SELECT c.id, c.candidate_state = 'rejected'
          FROM claims c
         WHERE c.id = ANY($1) AND c.is_current AND c.candidate_state <> 'committed'
         ORDER BY c.id LIMIT 1"#,
    )
    .bind(claims)
    .fetch_optional(&mut *conn)
    .await?;
    match uncommitted {
        None => Ok(()),
        Some((id, false)) => Err(DbError::waiting_candidate("claim", id)),
        Some((id, true)) => Err(DbError::Refused {
            kind: crate::RefusalKind::State,
            message: format!(
                "claim {id} was rejected in review, so it cannot be superseded or consolidated \
                 and nothing was written; submit the new text as a claim of its own"
            ),
        }),
    }
}

/// The agent that PERFORMS a supersession, and the write path it came through
/// (backlog 73085534; ownership P3, backlog 3d02368f).
///
/// The writer of a new claim is its author: the replacement is credited to
/// this agent (`claims.agent_id = agent`), and it inherits only the retired
/// claim's OWNER (the tenancy trigger, from `supersedes`), because control
/// belongs to the owning group and credit confers none. The retired claim
/// keeps its own author, so the original authorship stays recorded along the
/// `supersedes` chain. The act is also recorded as a graph relationship, the
/// #600 convention (`epigraph_ingest_executor::record_caller_authorship`): one
/// `AUTHORED` edge, `agent` -> `claim`, from `agent` to the replacement, with
/// properties `{"tool": tool, "was_created": true}`, written in the act's own
/// transaction, plus the act's reserved marker ([`SUPERSEDE_ACT_PROPERTY`]:
/// `tool`). Before P3 the replacement inherited the
/// retired claim's author and this edge was the only record of the writer;
/// those historical successors keep that credit (no backfill), and the edge
/// still names their writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupersedeActor {
    /// The acting agent (`agents.id`): the caller's agent over HTTP and MCP,
    /// the named custodian on the operator CLI.
    pub agent: Uuid,
    /// The write path, recorded as the edge's `tool` property and its
    /// [`SUPERSEDE_ACT_PROPERTY`] marker.
    pub tool: SupersedeTool,
    /// Why, when the caller was asked ([`Self::with_cause`]); `None` records
    /// no cause.
    pub cause: Option<SupersedeCause>,
}

impl SupersedeActor {
    /// `agent` acting through `tool`.
    #[must_use]
    pub const fn new(agent: Uuid, tool: SupersedeTool) -> Self {
        Self {
            agent,
            tool,
            cause: None,
        }
    }

    /// The same act, recording `cause`.
    #[must_use]
    pub const fn with_cause(mut self, cause: SupersedeCause) -> Self {
        self.cause = Some(cause);
        self
    }
}

/// The write paths a supersession comes through, spelled as its act's
/// `AUTHORED` edge records them (`properties.tool`, and the reserved
/// [`SUPERSEDE_ACT_PROPERTY`] marker).
///
/// A CLOSED set, because the marker's value is how the act's edge is told
/// apart from every other `AUTHORED` edge on a claim (the #600 properties
/// stay as they are beside it): the edge records who wrote THAT claim, so a later
/// supersession's edge migration leaves it where it is
/// ([`SUPERSEDE_ACT_TOOLS`] in `migrate_superseded_edges`), the operator
/// arming census reads it to attribute a (pre-P3) successor to its actor,
/// and the operator CLI's chain walk reads it to find a successor's origin
/// author.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupersedeTool {
    /// HTTP `POST /api/v1/claims/:id/supersede` and MCP `supersede_claim`.
    SupersedeClaim,
    /// The operator CLI's `custodial-supersede`.
    CustodialSupersede,
}

impl SupersedeTool {
    /// Every write path, in declaration order.
    pub const ALL: [Self; 2] = [Self::SupersedeClaim, Self::CustodialSupersede];

    /// The `tool` property the act's edge carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SupersedeClaim => "supersede_claim",
            Self::CustodialSupersede => "custodial-supersede",
        }
    }
}

impl ClaimRepository {
    /// Supersede a claim with a corrected version in a single transaction.
    ///
    /// Creates a new claim linked to the old one via `supersedes`, and marks
    /// the old claim `is_current = false`. Both operations are atomic.
    ///
    /// # Errors
    /// - `DbError::NotFound` if the old claim doesn't exist
    /// - `DbError::Refused` of kind `State` if the old claim is already
    ///   superseded, or sealed (`SEAL01`)
    /// - `DbError::QueryFailed` if the DB fails
    ///
    /// # Implementation Notes
    /// The UPDATE that marks the old claim `is_current = false` also sets
    /// `embedding = NULL` and `embedding_3072 = NULL` in the **same
    /// statement**.  This is required by the CHECK constraint
    /// `chk_deprecated_no_embedding` (migration 052), which fires
    /// per-statement rather than per-transaction: splitting the assignments
    /// across two UPDATE statements would violate the constraint between
    /// statements.  Any future caller — REST handlers, CLI tools, tests
    /// — must preserve this single-statement invariant.  See also
    /// [`ClaimRepository::mark_duplicate`] which is subject to the same
    /// constraint.
    ///
    /// # Edge migration policy (issue #398)
    ///
    /// Edges are re-pointed at the replacement in both directions, with one
    /// exception: the WEAKENING relationships
    /// ([`crate::repos::edge::WEAKENING_RELATIONSHIPS`] — `refutes`,
    /// `contradicts`) do NOT migrate, in either direction. They stay on
    /// `old_claim_id`.
    ///
    /// The rule follows from what an edge asserts. `A -refutes-> B` is a claim
    /// about a *specific pair of contents*. Supersession replaces one of those
    /// contents, so the relation has to be re-established, not assumed — and
    /// the same reasoning already stated fifty lines below for `properties`
    /// ("blanket copy would propagate the bug the supersede was meant to
    /// correct") applies with more force here, because a migrated weakening
    /// edge does not merely carry a stale value forward, it *suppresses the
    /// correction*: [`ClaimRepository::dispute_batch`] reads exactly these two
    /// relationships into `is_contested`, and `recall(exclude_contested: true)`
    /// drops contested rows.
    ///
    /// Both directions are excluded because both were observed corrupting
    /// production (issue #398):
    ///
    /// * **Incoming.** Refute the false claim, then correct it — the natural
    ///   correction workflow — and the refutation lands on the correction. The
    ///   fix arrives pre-refuted, by the very claim that motivated it.
    /// * **Outgoing.** A claim holding two `contradicts` edges was superseded
    ///   by a replacement that *retracted* those objections; the edges followed,
    ///   recording the retraction as contesting the claims it declared correct.
    ///   That instance was cleaned up by hand with `DELETE /api/v1/edges/:id`.
    ///
    /// Leaving an outgoing weakening edge on the superseded source is not a
    /// leak, because `dispute_batch` joins `claims src ON … AND src.is_current`:
    /// a retired contester stops counting automatically. The cost of the rule is
    /// therefore bounded and one-directional — a supersession that merely
    /// *sharpens* an existing refutation must re-file it via `link_epistemic`,
    /// exactly as it must re-set `properties`. The cost of the opposite default
    /// is unbounded and silent.
    ///
    /// Incoming STRENGTHENING edges still migrate, unchanged. They are the
    /// mirror-image judgement call, but their failure mode is the loss of a
    /// positive signal rather than the manufacture of a negative one, and
    /// changing them is not this function's decision to make.
    ///
    /// ## Step lineages (backlog 8d3b4527)
    ///
    /// `evolve_step(supersedes)` is a supersession too: it records
    /// `supersedes = parent`, and the request paths run the same administrative
    /// cascade. When the old and new claims share a non-null `step_lineage_id`,
    /// the migration also leaves `executes` (the workflow's FROZEN step; the
    /// head is resolved through the lineage), the workflow's chain edges
    /// `step_follows` / `phase_follows` in either direction (they link the
    /// frozen steps `executes` names, which is the id set
    /// `workflow_steps::ordered_steps` walks), `revises` in either direction
    /// (the lineage's branch history, like `supersedes`) on the retired step.
    /// A supersession made here writes no `step_lineage_id`, so the lineage
    /// rule does not apply to it. The rule is read from the rows, because the
    /// deferred replay knows nothing of the original caller.
    ///
    /// ## Agent authorship stays (ruling R-133)
    ///
    /// Every supersession, lineage or not, leaves agents' `asserts` /
    /// `AUTHORED` / `CORROBORATED` edges
    /// ([`STEP_LINEAGE_AGENT_AUTHORSHIP_RELATIONSHIPS`]) and
    /// any incoming edge carrying the act marker ([`SUPERSEDE_ACT_PROPERTY`])
    /// on the retired claim: they record who stated or wrote THAT content, and the
    /// successor (an evolve_step successor is written by its caller) is
    /// content they never saw. The dedup and merge cascades apply the same
    /// rule.
    ///
    /// ## Non-public steps keep their `executes` (OD-32)
    ///
    /// Whatever the lineage, a supersession of a claim whose `visibility` is
    /// not `public` leaves `executes`
    /// ([`NON_PUBLIC_FROZEN_RELATIONSHIPS`]) on the retired claim, in either
    /// direction. That edge is how a frozen workflow generation names its
    /// steps, and a pinned group-private generation is verified against it, so
    /// a plain supersede (which writes no lineage) must not re-point it. The
    /// dedup and merge cascades apply the same rule. The workflow keeps
    /// executing the retired step until a new generation is published; the
    /// chain edges `step_follows` / `phase_follows` still move as before
    /// outside a step lineage. A public step's `executes` moves as before. The
    /// rule is read from the old claim's row, so the deferred replay gives the
    /// same result.
    ///
    /// ## Self-loop guards — deliberately unreachable
    ///
    /// Both statements also carry [`ClaimRepository::mark_duplicate`]'s
    /// `source_id`/`target_id` self-loop guards, and unlike there they are
    /// **defence in depth, not a live defect fix**. Issue #398 reports the
    /// guards as missing; they are, but nothing can currently reach them on a
    /// database that has carried `edges_no_self_loop` from the start:
    ///
    /// * `supersede` MINTS `new_uuid` in this transaction, so no pre-existing
    ///   edge can already name it (the only one that does is the `supersedes`
    ///   edge inserted above, excluded by `lower(relationship) <> 'supersedes'`).
    ///   Contrast `mark_duplicate`, whose canonical claim pre-exists and
    ///   routinely already has edges — there the guards are load-bearing.
    /// * The remaining shape — a pre-existing `old -rel-> old` self-edge that
    ///   the two statements would compose into `new -rel-> new` — is refused
    ///   on insert by `edges_no_self_loop`
    ///   (`CHECK (source_id <> target_id OR source_type <> target_type)`,
    ///   migration 001). Not every database has always had it: an `edges`
    ///   older than 001 can lack it until migration 496 puts it back `NOT
    ///   VALID`, which leaves the self-edges it already holds. There the
    ///   guards decide.
    ///
    /// They are kept anyway because the schema CHECK's failure mode is worse
    /// than the guards': were a future migration to relax it, an ungarded
    /// UPDATE that produced a self-loop would abort the whole transaction and
    /// turn a bad edge into a failed supersession. The guard degrades that to
    /// "this one edge does not migrate". There is no test pinning them, because
    /// the precondition cannot be constructed through the schema a test
    /// database is built with.
    #[instrument(skip(pool))]
    pub async fn supersede(
        pool: &PgPool,
        old_claim_id: ClaimId,
        new_content: &str,
        new_truth: TruthValue,
        reason: &str,
        actor: SupersedeActor,
    ) -> Result<(Uuid, Uuid), DbError> {
        let mut tx = pool.begin().await?;
        let ids =
            Self::supersede_conn(&mut tx, old_claim_id, new_content, new_truth, reason, actor)
                .await?;
        tx.commit().await?;
        Ok(ids)
    }

    /// [`Self::supersede`] on a connection the CALLER owns, so it can run inside
    /// a viewer-stamped transaction (`ScopedPool::begin_as`) and commit with
    /// whatever else that transaction writes.
    ///
    /// Every statement is an `UPDATE`/`INSERT` on `claims` or `edges`, so
    /// migration 077's `*_tenancy` `WITH CHECK` governs each one. On an
    /// unstamped session the writable set is `{}` and the first UPDATE is
    /// refused with `42501` on a schema without the orphan `*_privacy` policies.
    /// Stamped, the database admits exactly the supersessions the stamp's
    /// writable set covers. The caller must run this in a transaction: it issues
    /// several statements that must land together, and it does not begin one.
    ///
    /// # Migration 117: a PRIVILEGED session only
    ///
    /// The edge migration re-points edges whatever their owner: an incoming
    /// edge is its SOURCE's writer's assertion, not the superseder's. Since 117
    /// a non-privileged session's UPDATE of an edge it does not own matches no
    /// row, so on such a session this would retire the claim and silently
    /// leave other writers' edges on it. It therefore refuses a non-privileged
    /// session outright. A request path runs [`Self::supersede_act_conn`] on
    /// the caller's stamped transaction and [`Self::migrate_superseded_edges_conn`]
    /// on the maintenance connection (`epigraph_engine::admin_cascade`).
    ///
    /// # Errors
    /// As [`Self::supersede`]: `DbError::NotFound` for a missing (or, on a
    /// filtered session, invisible) claim, `DbError::QueryFailed` for an
    /// already-superseded one or any refused statement, `DbError::InvalidData`
    /// on a non-privileged session.
    pub async fn supersede_conn(
        conn: &mut sqlx::PgConnection,
        old_claim_id: ClaimId,
        new_content: &str,
        new_truth: TruthValue,
        reason: &str,
        actor: SupersedeActor,
    ) -> Result<(Uuid, Uuid), DbError> {
        require_privileged_session(
            &mut *conn,
            "supersede_conn (its edge migration re-points other writers' edges)",
        )
        .await?;
        // The act holds the old claim until the move of its links asks for the claims
        // they name: all of them first, in one id order, after the lock on the content
        // that every writer of a claim takes before its first row. There is no
        // successor to name yet.
        let old_uuid: Uuid = old_claim_id.into();
        let content_hash = ContentHasher::hash(new_content.as_bytes());
        Self::lock_claim_any_visibility(&mut *conn, content_hash.as_slice(), actor.agent).await?;
        crate::repos::edge::EdgeRepository::lock_claims_of_retirement_conn(
            &mut *conn,
            &[old_uuid],
            old_uuid,
        )
        .await?;
        // Unsigned: the privileged one-transaction form has no request
        // transport whose key could attest the act's edges (its callers are the
        // pool form and maintenance fixtures). A request path signs through
        // `supersede_act_conn` with its own key.
        let (new_uuid, old_uuid) = Self::supersede_act_conn(
            &mut *conn,
            None,
            old_claim_id,
            new_content,
            new_truth,
            reason,
            actor,
        )
        .await?;
        migrate_superseded_edges(&mut *conn, old_uuid, &[new_uuid]).await?;
        Ok((new_uuid, old_uuid))
    }

    /// The supersession's own act, and nothing else: retire `old_claim_id`,
    /// insert its replacement and the `supersedes` edge between them, and
    /// record `actor` as the replacement's `AUTHORED` edge. The replacement is
    /// credited to `actor` and owned by the retired claim's owner (see
    /// [`SupersedeActor`]).
    /// Returns `(new_id, old_id)`.
    ///
    /// Every row it writes is a row the superseder authors (its own claim, the
    /// replacement, which inherits the old claim's tenancy, and the edge
    /// between the two), so it runs on the CALLER's stamped transaction and
    /// the database decides write authority exactly as before. It does NOT
    /// migrate the old claim's other edges: those belong to whoever asserted
    /// them, and moving them is the administrative cascade's job
    /// ([`Self::migrate_superseded_edges_conn`], migration 117). The caller
    /// must run this in a transaction.
    ///
    /// It takes [`Self::lock_claim_any_visibility`] for the replacement first,
    /// before the old claim's row lock.
    ///
    /// The replacement and the act's two edges (`supersedes` and the actor's
    /// `AUTHORED`) are attested at INSERT by `key` (backlog `dae795f8`,
    /// `953d5707`): the request
    /// transport's own key (the MCP server's, the API's), never the
    /// actor's. With `key = None` they are written unsigned (an operator CLI
    /// with no entity signer).
    ///
    /// # Errors
    /// As [`Self::supersede_conn`], without its privilege requirement;
    /// `DbError::InvalidData` if a stored edge cannot be attested; and
    /// `DbError::Refused` of kind `State` (`SEAL01`) for a sealed claim, whose
    /// replacement would be stored in plaintext ([`refuse_sealed_predecessor`]),
    /// or for one waiting for review or rejected
    /// ([`refuse_uncommitted_claims`]), before anything is written.
    pub async fn supersede_act_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        old_claim_id: ClaimId,
        new_content: &str,
        new_truth: TruthValue,
        reason: &str,
        actor: SupersedeActor,
    ) -> Result<(Uuid, Uuid), DbError> {
        let old_uuid: Uuid = old_claim_id.into();
        let new_uuid = Uuid::new_v4();
        let content_hash = ContentHasher::hash(new_content.as_bytes());
        let new_truth_val = new_truth.value();

        Self::lock_claim_any_visibility(&mut *conn, content_hash.as_slice(), actor.agent).await?;
        sqlx::query(LOCK_CLAIM_TO_RETIRE)
            .bind(old_uuid)
            .execute(&mut *conn)
            .await?;
        refuse_sealed_predecessor(&mut *conn, old_uuid).await?;
        refuse_uncommitted_claims(&mut *conn, &[old_uuid]).await?;

        // Retire the old claim and read the labels the replacement carries in
        // ONE statement. `AND is_current` is what makes two concurrent
        // supersessions of one claim mutually exclusive: under READ COMMITTED
        // the second blocks on the first's row lock, re-evaluates the WHERE
        // once the first commits, and matches nothing. A separate unlocked
        // `SELECT is_current` followed by `UPDATE … WHERE id = $1` let both
        // pass and insert two current successors.
        //
        // Both embedding columns are nulled in this same statement: the CHECK
        // constraint `chk_deprecated_no_embedding` (migration 052) fires
        // per-statement, not per-transaction, so a two-step update would
        // violate it between statements.
        //
        // Labels are carried so that downstream consumers that filter by
        // labels (e.g. find_workflow's `labels @> ['workflow']` predicate) do
        // not silently lose the replacement. Properties are NOT carried
        // forward: if the supersession is fixing something that lived in
        // `properties` (e.g. a stale `confidence_source`), blanket copy would
        // propagate the bug the supersede was meant to correct. Callers that
        // want to preserve specific properties on the new claim should set
        // them via a follow-up `patch_claim`.
        //
        // The typed retirement record (`retired_kind = 'revision'`, who and
        // when) lands in this same statement; `retired_into` waits for the
        // successor's INSERT below, because migration 398's guard refuses a
        // pointer at a claim the session cannot see, and the successor does
        // not exist yet.
        let retire_sql = format!(
            "{drop_space_vectors}\
             UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL, \
             {record}, retired_cause = $4, updated_at = NOW() WHERE id = $1 AND is_current \
             RETURNING COALESCE(labels, ARRAY[]::text[])",
            drop_space_vectors = drop_space_vectors_cte("= $1"),
            record = retirement_record_set_sql("$2", "NULL", "$3"),
        );
        let retired: Option<Vec<String>> = sqlx::query_scalar(&retire_sql)
            .bind(old_uuid)
            .bind(RETIRED_KIND_REVISION)
            .bind(actor.agent)
            .bind(actor.cause.map(SupersedeCause::as_str))
            .fetch_optional(&mut *conn)
            .await?;

        let mut old_labels = match retired {
            Some(r) => r,
            None => {
                // Nothing retired: tell a missing claim from a retired one, the
                // two refusals this function has always distinguished.
                let is_current: Option<bool> = sqlx::query_scalar(
                    r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read classifies the refusal of the mutation it guards, not a disclosure to a caller.
                     SELECT COALESCE(is_current, true) FROM claims WHERE id = $1"#,
                )
                .bind(old_uuid)
                .fetch_optional(&mut *conn)
                .await?;
                return Err(match is_current {
                    None => DbError::NotFound {
                        entity: "Claim".to_string(),
                        id: old_uuid,
                    },
                    // State: the claim was retired before this request.
                    Some(false) => DbError::Refused {
                        kind: crate::RefusalKind::State,
                        message: format!("Claim {} has already been superseded", old_uuid),
                    },
                    // Visible and current, yet the UPDATE matched no row: the
                    // session may read it but not retire it (an UPDATE policy
                    // whose USING hides the row, e.g. an elevated session's
                    // `claims_elevated_no_update`). Refuse rather than insert
                    // a successor next to a still-current claim; both
                    // transports map `WriteRefused` to a denial (HTTP 403,
                    // MCP INVALID_REQUEST).
                    Some(true) => DbError::WriteRefused {
                        entity: "Claim".to_string(),
                        id: old_uuid,
                        action: "supersede".to_string(),
                    },
                });
            }
        };
        // Per-submission review flags describe the OLD content, not the
        // replacement's, so they do not carry (see `NON_CARRIED_LABELS`).
        old_labels.retain(|l| !NON_CARRIED_LABELS.contains(&l.as_str()));

        // Insert new claim with supersedes link, credited to its writer (the
        // acting agent; ownership P3) and carrying forward only labels from
        // the old row. Its owner and visibility are the old claim's, through
        // the tenancy trigger's `supersedes` inheritance. Embeddings are intentionally NOT copied: the new
        // claim's content differs and any stale vector would mislead semantic
        // search. Properties are NOT copied either (see above) — callers must
        // re-set them explicitly if needed.
        let (signature, signer_id) = attested_claim_signature(key, &content_hash);
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                                 supersedes, is_current, labels, signature, signer_id, \
                                 created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, true, $7, $8, $9, NOW(), NOW())",
        )
        .bind(new_uuid)
        .bind(new_content)
        .bind(content_hash.as_slice())
        .bind(new_truth_val)
        .bind(actor.agent)
        .bind(old_uuid)
        .bind(&old_labels)
        .bind(signature)
        .bind(signer_id)
        .execute(&mut *conn)
        .await?;
        let pointed = sqlx::query(
            "UPDATE claims SET retired_into = $2 \
              WHERE id = $1 AND NOT is_current AND retired_kind = $3 AND retired_into IS NULL",
        )
        .bind(old_uuid)
        .bind(new_uuid)
        .bind(RETIRED_KIND_REVISION)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        revision_pointed(pointed, old_uuid)?;

        // Insert supersedes edge for graph traversal. Signed at INSERT when
        // the caller passes its key; the edge then carries the writer's clock,
        // not the transaction's `NOW()`. The recorded cause goes with the reason.
        let mut lineage = serde_json::json!({ "reason": reason });
        if let Some(cause) = actor.cause {
            lineage["kind"] = cause.as_str().into();
        }
        crate::repos::edge::EdgeRepository::create_signed_conn(
            &mut *conn,
            key,
            new_uuid,
            "claim",
            old_uuid,
            "claim",
            "supersedes",
            Some(lineage),
            None,
            None,
        )
        .await?;

        // The acting agent (backlog 73085534): the act's own record of who
        // wrote the replacement. Since ownership P3 it names the replacement's
        // author; before P3 the replacement was credited to the RETIRED
        // claim's author and this edge was the only record of its writer, so
        // readers of historical successors (the census, the operator CLI's
        // chain walk) still read it. The #600 convention, spelled as
        // `epigraph_ingest_executor::record_caller_authorship` writes it (that
        // crate depends on this one, so the call is the repo function it
        // uses), plus the reserved `SUPERSEDE_ACT_PROPERTY` marker that tells
        // this edge apart from any other `AUTHORED` edge. Tenancy comes from the endpoints (`epigraph_edges_tenancy`).
        // A failure is an error: the act rolls back rather than land a
        // successor with no record of who wrote it.
        // The act declares itself to migration 399's guard
        // (`SUPERSEDE_ACT_SETTING`) for this INSERT alone, inside a savepoint
        // of its own: an error rolls the declaration back with it, and it is
        // cleared before the savepoint is released, so no other write of the
        // caller's transaction can carry the key.
        {
            use sqlx::Acquire;
            let mut sp = conn.begin().await?;
            declare_supersede_act(&mut sp, true).await?;
            crate::repos::edge::EdgeRepository::create_if_not_exists_signed_conn(
                &mut sp,
                key,
                actor.agent,
                "agent",
                new_uuid,
                "claim",
                "AUTHORED",
                Some(serde_json::json!({
                    "tool": actor.tool.as_str(),
                    "was_created": true,
                    SUPERSEDE_ACT_PROPERTY: actor.tool.as_str(),
                })),
                None,
                None,
            )
            .await?;
            declare_supersede_act(&mut sp, false).await?;
            sp.commit().await?;
        }

        Ok((new_uuid, old_uuid))
    }

    /// The supersession's edge migration, as the administrative cascade runs it
    /// after the caller's [`Self::supersede_act_conn`] committed.
    ///
    /// Re-verifies the committed act first (`new_id` supersedes `old_id`, and
    /// `old_id` is retired), so it acts only on a supersession that happened,
    /// and it is idempotent: a second run finds no edge left on `old_id` to
    /// move. That makes it the replay of a deferred cascade too. Runs in its
    /// own transaction (a SAVEPOINT when the connection is already in one).
    ///
    /// # Errors
    /// `DbError::InvalidData` on a non-privileged session, or when the claims
    /// do not record `new_id` superseding a retired `old_id`;
    /// `DbError::QueryFailed` on any failed statement.
    pub async fn migrate_superseded_edges_conn(
        conn: &mut sqlx::PgConnection,
        old_id: Uuid,
        new_id: Uuid,
    ) -> Result<SupersedeEdgeMigration, DbError> {
        use sqlx::Acquire;
        require_privileged_session(
            &mut *conn,
            "migrate_superseded_edges_conn (it re-points other writers' edges)",
        )
        .await?;
        let mut tx = conn.begin().await?;
        let recorded: Option<(Option<Uuid>, bool)> = sqlx::query_as(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection; this read verifies the act the mutation follows.
            SELECT n.supersedes, COALESCE(o.is_current, true)
              FROM claims n LEFT JOIN claims o ON o.id = $2
             WHERE n.id = $1"#,
        )
        .bind(new_id)
        .bind(old_id)
        .fetch_optional(&mut *tx)
        .await?;
        match recorded {
            Some((Some(sup), false)) if sup == old_id => {}
            _ => {
                return Err(DbError::InvalidData {
                    reason: format!(
                        "claim {new_id} does not supersede a retired claim {old_id}; \
                         refusing to migrate its edges"
                    ),
                })
            }
        }
        if let Err(reason) = lock_move_onto(&mut tx, None, old_id, new_id).await? {
            return Err(DbError::InvalidData { reason });
        }
        let migration = migrate_superseded_edges(&mut tx, old_id, &[new_id]).await?;
        tx.commit().await?;
        Ok(migration)
    }

    /// [`Self::migrate_superseded_edges_conn`] for the administrative cascade
    /// (`epigraph_engine::admin_cascade::apply_after_supersede`, live and
    /// replayed): the edges move onto the CURRENT head of the supersedes chain
    /// that starts at `new_id`, not onto `new_id` itself. Returns the migration
    /// and that chain: `new_id`, then each claim that replaced it in turn,
    /// ending with the head (`[new_id]` while `new_id` is current).
    ///
    /// A deferred cascade can be replayed after its recorded successor was
    /// itself superseded (a group writer revising a group-owned custodial
    /// successor before the replay, or a failed deferral overtaken): moved onto
    /// the retired successor, the predecessor's edges would stay on a claim
    /// that traversal and belief from the live head never reach (backlog
    /// 6a670eab). The chain is read through `viewer` (the maintenance
    /// session's bypass viewer) by the un-mark's own walk, with every claim of
    /// it held `FOR SHARE` until this transaction ends ([`lock_move_onto`]), so the
    /// head cannot be retired while the edges move onto it. Refused, with nothing moved, when
    /// there is no single current head: a claim of the chain was marked a
    /// duplicate, retired with no replacement, or replaced twice.
    ///
    /// # Errors
    /// As [`Self::migrate_superseded_edges_conn`], and `DbError::InvalidData`
    /// when the chain has no single current head.
    pub async fn migrate_superseded_edges_to_head_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        old_id: Uuid,
        new_id: Uuid,
    ) -> Result<(SupersedeEdgeMigration, Vec<Uuid>), DbError> {
        use sqlx::Acquire;
        require_privileged_session(
            &mut *conn,
            "migrate_superseded_edges_to_head_conn (it re-points other writers' edges)",
        )
        .await?;
        let mut tx = conn.begin().await?;
        // The act's verification, as `migrate_superseded_edges_conn` reads it,
        // through `viewer` like the chain walk below (the bypass viewer's
        // fragments are empty).
        let sql = viewer.splice(
            "SELECT n.supersedes, COALESCE(o.is_current, true) \
               FROM claims n LEFT JOIN claims o ON o.id = $2 /* {VISIBILITY:o} */ \
              WHERE n.id = $1 /* {VISIBILITY:n} */",
            3,
        );
        let mut q = sqlx::query_as::<_, (Option<Uuid>, bool)>(&sql)
            .bind(new_id)
            .bind(old_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        match q.fetch_optional(&mut *tx).await? {
            Some((Some(sup), false)) if sup == old_id => {}
            _ => {
                return Err(DbError::InvalidData {
                    reason: format!(
                        "claim {new_id} does not supersede a retired claim {old_id}; \
                         refusing to migrate its edges"
                    ),
                })
            }
        }
        let chain = match lock_move_onto(&mut tx, Some(viewer), old_id, new_id).await? {
            Ok(chain) => chain,
            Err(why) => {
                return Err(DbError::InvalidData {
                    reason: format!(
                        "claim {old_id} was replaced by {new_id}, whose supersedes chain has \
                         no single current head ({why}); refusing to migrate its edges"
                    ),
                })
            }
        };
        let migration = migrate_superseded_edges(&mut tx, old_id, &chain).await?;
        tx.commit().await?;
        Ok((migration, chain))
    }

    /// Deprecate a single claim: drop its truth to the 0.05 sentinel, flip
    /// `is_current = false`, and NULL its `embedding` and `embedding_3072` in
    /// one statement.
    ///
    /// This is the canonical deprecation primitive for workflow claims. It is
    /// the THIRD `is_current = false` cleanup path (alongside `supersede` and
    /// `mark_duplicate`); per CLAUDE.md "Embedding policy → Cleanup paths",
    /// any path flipping `is_current = false` MUST null both embedding
    /// columns in the same statement so the row drops out of semantic recall
    /// and does not inflate the `stale_present` audit count.
    ///
    /// Returns the number of rows affected (0 when `id` does not exist).
    /// Idempotent: re-running on an already-deprecated claim is a no-op flip
    /// plus a no-op NULL — safe to call twice (used as the post-deploy
    /// remediation path for claims deprecated by the pre-fix binary).
    ///
    /// Uses the runtime `sqlx::query` (string) form — NOT the compile-time
    /// `query!` macro — to match the existing deprecation call-sites and to
    /// avoid touching `.sqlx/` (no `cargo sqlx prepare` required).
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    /// # The connection is generic, and that is what makes this table writable
    ///
    /// This is an `UPDATE claims`, so migration 077's `claims_tenancy`
    /// `WITH CHECK (owner_group_id = ANY(epigraph_writable_groups()))` governs
    /// it, and an unstamped application session's writable set is `{}` — the
    /// UPDATE is refused with `42501`. Only a `ScopedPool::begin_as` connection
    /// can satisfy it, and that is a transaction rather than a pool. `&PgPool`
    /// and `&mut PgConnection` both satisfy [`sqlx::Acquire`]; the lock and the
    /// UPDATE are one transaction on a pool, a savepoint on a transaction.
    pub async fn deprecate_claim<'c, A: sqlx::Acquire<'c, Database = sqlx::Postgres>>(
        conn: A,
        id: ClaimId,
    ) -> Result<u64, DbError> {
        let uuid: Uuid = id.into();
        let mut tx = conn.begin().await?;
        sqlx::query(LOCK_CLAIM_TO_RETIRE)
            .bind(uuid)
            .execute(&mut *tx)
            .await?;
        // The typed retirement record (a withdrawal: no successor) is written
        // only on a row this call retires; a row already retired keeps its own.
        let sql = format!(
            "{drop_space_vectors}\
             UPDATE claims \
             SET truth_value = 0.05, is_current = false, embedding = NULL, \
                 embedding_3072 = NULL, {record}, updated_at = NOW() \
             WHERE id = $1",
            drop_space_vectors = drop_space_vectors_cte("= $1"),
            record = retirement_record_set_sql("$2", "NULL", "NULL"),
        );
        let result = sqlx::query(&sql)
            .bind(uuid)
            .bind(RETIRED_KIND_WITHDRAWAL)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected())
    }

    /// [`Self::deprecate_claim`] (same `SET` list, so both ANN columns are
    /// nulled in the same statement, CLAUDE.md "Cleanup paths"), restricted to
    /// a row that is still current, so `rows_affected` means "this call retired
    /// it". `deprecate_workflow` reports only claims whose state changed
    /// (U017; backlog fe874d2a): a re-run must report nothing. Its flat
    /// (claim-id) path calls this; the hierarchical path calls
    /// [`Self::retire_for_workflow_deprecation`], which also marks the
    /// retirement for a later revival.
    ///
    /// # Errors
    /// Returns `DbError` if the statement fails, including a `42501` refusal
    /// by `claims_tenancy`'s `WITH CHECK` on a session that may not write it.
    pub async fn deprecate_claim_if_current<'c, A: sqlx::Acquire<'c, Database = sqlx::Postgres>>(
        conn: A,
        id: ClaimId,
    ) -> Result<u64, DbError> {
        Self::deprecate_claim_if_current_by(conn, id, None).await
    }

    /// [`Self::deprecate_claim_if_current`] naming the agent the retirement
    /// is recorded as made by (`retired_by`) on a PRIVILEGED session, which
    /// migration 398's guard does not stamp: an operator verb on the
    /// maintenance connection passes its operator. On an application session
    /// the guard records the session principal whatever this names.
    ///
    /// # Errors
    /// As [`Self::deprecate_claim_if_current`].
    pub async fn deprecate_claim_if_current_by<
        'c,
        A: sqlx::Acquire<'c, Database = sqlx::Postgres>,
    >(
        conn: A,
        id: ClaimId,
        actor: Option<Uuid>,
    ) -> Result<u64, DbError> {
        let uuid: Uuid = id.into();
        let mut tx = conn.begin().await?;
        sqlx::query(LOCK_CLAIM_TO_RETIRE)
            .bind(uuid)
            .execute(&mut *tx)
            .await?;
        let sql = format!(
            "{drop_space_vectors}\
             UPDATE claims \
             SET truth_value = 0.05, is_current = false, embedding = NULL, \
                 embedding_3072 = NULL, {record}, updated_at = NOW() \
             WHERE id = $1 AND is_current",
            drop_space_vectors = drop_space_vectors_cte("= $1"),
            record = retirement_record_set_sql("$2", "NULL", "$3"),
        );
        let result = sqlx::query(&sql)
            .bind(uuid)
            .bind(RETIRED_KIND_WITHDRAWAL)
            .bind(actor)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected())
    }

    /// The `properties` key [`Self::retire_for_workflow_deprecation`] writes
    /// and [`Self::revive_workflow_deprecation_retired`] reads and removes.
    pub const WORKFLOW_DEPRECATION_RETIRED_KEY: &'static str = "workflow_deprecation_retired";

    /// [`Self::deprecate_claim_if_current`] for a hierarchical workflow's
    /// deprecation, which also MARKS the retirement: `properties` gains
    /// [`Self::WORKFLOW_DEPRECATION_RETIRED_KEY`] holding the truth value the
    /// claim had, so a later generation (or `add_step`) that reuses the claim's
    /// exact text can tell this retirement apart from an `evolve_step`
    /// supersede (which also sets `is_current = false`, on purpose, with no
    /// marker) and revive it (backlog 1767f2ae).
    ///
    /// # Errors
    /// As [`Self::deprecate_claim_if_current`].
    pub async fn retire_for_workflow_deprecation<
        'c,
        A: sqlx::Acquire<'c, Database = sqlx::Postgres>,
    >(
        conn: A,
        id: ClaimId,
    ) -> Result<u64, DbError> {
        let uuid: Uuid = id.into();
        let mut tx = conn.begin().await?;
        sqlx::query(LOCK_CLAIM_TO_RETIRE)
            .bind(uuid)
            .execute(&mut *tx)
            .await?;
        let sql = format!(
            "{drop_space_vectors}\
             UPDATE claims \
             SET truth_value = 0.05, is_current = false, embedding = NULL, \
                 embedding_3072 = NULL, {record}, updated_at = NOW(), \
                 properties = COALESCE(properties, '{{}}'::jsonb) \
                     || jsonb_build_object($2::text, \
                                           jsonb_build_object('truth_value', truth_value)) \
             WHERE id = $1 AND is_current",
            drop_space_vectors = drop_space_vectors_cte("= $1"),
            record = retirement_record_set_sql("$3", "NULL", "NULL"),
        );
        let result = sqlx::query(&sql)
            .bind(uuid)
            .bind(Self::WORKFLOW_DEPRECATION_RETIRED_KEY)
            .bind(RETIRED_KIND_WITHDRAWAL)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected())
    }

    /// Undo [`Self::retire_for_workflow_deprecation`] for a claim a live
    /// workflow is about to execute again: `is_current = true`, the recorded
    /// truth value back, the marker removed. `true` when this call revived it.
    ///
    /// Only a MARKED, non-current claim that names no claim it was retired
    /// into (its own `supersedes` is NULL) and has no successor (no claim
    /// `supersedes` it) is revived, so a claim an `evolve_step` superseded, or
    /// one retired by any other path, stays retired. The `supersedes` test is
    /// for legacy rows: `mark_duplicate` and consolidation now refuse a claim
    /// that is already retired, but an earlier mark could fold a deprecated
    /// step into another claim, which wrote the target into the step's own
    /// `supersedes` and left the marker in place. The vectors were nulled at
    /// retirement; the caller re-embeds the revived claim, and the job
    /// migration 480's trigger queues carries it out if that is lost.
    ///
    /// # Errors
    /// Returns `DbError` if the statement fails, including a `42501` refusal
    /// by `claims_tenancy`'s `WITH CHECK` on a session that may not write it.
    pub async fn revive_workflow_deprecation_retired<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<bool, DbError> {
        let result = sqlx::query(
            "UPDATE claims c \
             SET is_current = true, \
                 truth_value = (c.properties -> $2::text ->> 'truth_value')::float8, \
                 properties = c.properties - $2::text, \
                 retired_kind = NULL, retired_into = NULL, retired_at = NULL, \
                 retired_by = NULL, \
                 updated_at = NOW() \
             WHERE c.id = $1 AND NOT c.is_current AND c.supersedes IS NULL \
               AND (c.properties -> $2::text ->> 'truth_value') IS NOT NULL \
               AND NOT EXISTS (SELECT 1 FROM claims s WHERE s.supersedes = c.id)",
        )
        .bind(id)
        .bind(Self::WORKFLOW_DEPRECATION_RETIRED_KEY)
        .execute(executor)
        .await?;
        Ok(result.rows_affected() == 1)
    }
}

/// Declare [`SUPERSEDE_ACT_SETTING`] on `conn`'s transaction (`on`) or clear
/// it. Only the supersede act's act-edge INSERT
/// ([`ClaimRepository::supersede_act_conn`]) calls it, inside a savepoint of
/// its own.
async fn declare_supersede_act(conn: &mut sqlx::PgConnection, on: bool) -> Result<(), DbError> {
    sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
        .bind(SUPERSEDE_ACT_SETTING)
        .bind(if on { "on" } else { "" })
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// SQL: a live edge other than the row being moved already states, on the
/// destination `$1`, the fact the moved row would state once it is moved
/// (backlog c7b9d39f).
///
/// `kept` is the column of the moved row's other endpoint (`source_id` for an
/// incoming re-point, `target_id` for an outgoing one); `incoming` says which
/// end `$1` takes. The match is `link_epistemic`'s idempotency probe
/// (`EdgeRepository::create_if_absent_conn`, `DedupProbe::InForce`): same ids,
/// a relationship in the same spelling set
/// (`epigraph_core::edge::relationships::relationship_spellings`: the
/// case-folded relationships in `$folded` match their lower- and upper-case
/// spellings, every other relationship byte-exact), and the existing edge in
/// force. A symmetric relationship (`$symmetric`) also matches the reverse
/// pair, as `link_epistemic`'s symmetric probe
/// (`EdgeRepository::create_symmetric_if_absent_oriented_signed_conn`, which
/// also counts only an edge in force) does.
///
/// The probe runs on the caller's stamped transaction, where RLS hides every
/// edge the caller may not read; this check runs on the maintenance
/// connection, which sees every group's edges. So the twin must also be one
/// every reader of the moved row can see: a PUBLIC edge, or one with the moved
/// row's own `visibility`, `owner_group_id` and `co_owner_group_id`
/// (`edges_tenancy` decides readability from exactly those columns). A twin
/// private to another group states the fact to that group only: counting it
/// would strip the fact from the head for every other reader, and the edge left
/// behind would tell them the hidden twin exists.
///
/// A twin nobody has accepted (a candidate or rejected edge) carries no belief,
/// so it does not stand in for a committed row, as in [`states_the_same_sql`];
/// the committed row moves beside it. The exception is a pair that a unique
/// index allows one row in force (`alternative_of`, `shifted_to`, the matcher's
/// symmetric links): there the row stays.
///
/// `moved`, when given, is the array of edges this cascade itself moved onto
/// `$1`: they are the retired claim's own, so [`states_the_same_sql`] judges
/// the row against them, not this check.
fn live_duplicate_on_destination_sql(
    kept: &str,
    incoming: bool,
    folded: &str,
    symmetric: &str,
    moved: Option<&str>,
) -> String {
    let not_moved = moved.map_or_else(String::new, |m| format!("AND d.id <> ALL({m}) "));
    let (same, reverse) = if incoming {
        (
            format!("d.source_id = edges.{kept} AND d.target_id = $1"),
            format!("d.source_id = $1 AND d.target_id = edges.{kept}"),
        )
    } else {
        (
            format!("d.source_id = $1 AND d.target_id = edges.{kept}"),
            format!("d.source_id = edges.{kept} AND d.target_id = $1"),
        )
    };
    format!(
        "EXISTS (SELECT 1 FROM edges d \
                  WHERE d.id <> edges.id {not_moved}\
                    AND (d.valid_to IS NULL OR d.valid_to > now()) \
                    AND (d.candidate_state = 'committed' \
                         OR d.candidate_state = edges.candidate_state \
                         OR lower(edges.relationship) IN ('alternative_of', 'shifted_to') \
                         OR (d.properties->>'source' = 'cross_source_matcher' \
                             AND edges.properties->>'source' = 'cross_source_matcher')) \
                    AND (d.relationship = edges.relationship \
                         OR (lower(edges.relationship) = ANY({folded}) \
                             AND d.relationship IN (lower(edges.relationship), \
                                                    upper(edges.relationship)))) \
                    AND (({same}) \
                         OR (lower(edges.relationship) = ANY({symmetric}) AND {reverse})) \
                    AND (d.visibility = 'public' \
                         OR (d.visibility = edges.visibility \
                             AND d.owner_group_id IS NOT DISTINCT FROM edges.owner_group_id \
                             AND d.co_owner_group_id IS NOT DISTINCT FROM edges.co_owner_group_id)))"
    )
}

/// SQL: edge `t` of the retired claim says everything its edge `m` says, to
/// every reader of `m` (backlog 54ae8f50): a relationship in the same spelling
/// set, `m`'s readers, a candidate state that stands for `m`'s, every property
/// of `m`, and equal labels, `prov_type`, `dimension_score` and `valid_from`.
/// `retire-repeated-edges` reads a link the same way, so an edge that states a
/// rationale, locator or label of its own moves beside the others.
///
/// `executes` is never a repeat: each row is one place in a plan.
fn states_the_same_sql(t: &str, m: &str, folded: &str) -> String {
    format!(
        "(lower({m}.relationship) <> 'executes' \
          AND ({t}.relationship = {m}.relationship \
               OR (lower({m}.relationship) = ANY({folded}) \
                   AND {t}.relationship IN (lower({m}.relationship), upper({m}.relationship)))) \
          AND ({t}.visibility = 'public' \
               OR ({t}.visibility = {m}.visibility \
                   AND {t}.owner_group_id IS NOT DISTINCT FROM {m}.owner_group_id \
                   AND {t}.co_owner_group_id IS NOT DISTINCT FROM {m}.co_owner_group_id)) \
          AND ({t}.candidate_state = 'committed' OR {t}.candidate_state = {m}.candidate_state) \
          AND {t}.properties @> {m}.properties \
          AND {t}.labels @> {m}.labels AND {m}.labels @> {t}.labels \
          AND {t}.prov_type IS NOT DISTINCT FROM {m}.prov_type \
          AND {t}.dimension_score IS NOT DISTINCT FROM {m}.dimension_score \
          AND {t}.valid_from IS NOT DISTINCT FROM {m}.valid_from)"
    )
}

/// SQL: a row of the CTE `movers` that sorts before the moved row states the
/// same ([`states_the_same_sql`]).
///
/// [`live_duplicate_on_destination_sql`] sees only what the destination held
/// when the statement started, so two edges on the retired claim that state
/// ONE fact would both pass it and both arrive. `movers` holds every edge the
/// statement would otherwise move, locked, and exactly one row of each fact
/// goes; a row that says something no earlier row says goes too. Among
/// twins the order is committed first (a candidate or rejected edge carries
/// no belief, migration 417, so it never stands in for a committed one), then
/// public, then the one that keys a live BBA (a BBA follows its edge, so the
/// belief stays with the edge that moves), then oldest, then id. Both
/// conditions are transitive, so the first
/// row of a fact always moves and every reader of a row left behind reads it.
///
/// A symmetric relationship's reverse twin is the OTHER statement's row:
/// [`reverse_twin_moved_sql`]. Where a unique index allows a pair one row in
/// force (`alternative_of`, `shifted_to`, the matcher's `corroborates`), the
/// retired claim never held a second, so moving every differing row cannot
/// collide.
fn earlier_mover_states_it_sql(kept: &str, folded: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM movers t \
                  WHERE t.id <> m.id AND t.{kept} = m.{kept} AND {} \
                    AND (t.candidate_state <> 'committed', t.visibility <> 'public', \
                         NOT t.keys_bba, t.created_at, t.id) \
                      < (m.candidate_state <> 'committed', m.visibility <> 'public', \
                         NOT m.keys_bba, m.created_at, m.id))",
        states_the_same_sql("t", "m", folded)
    )
}

/// SQL, for the outgoing re-point: the incoming re-point just moved (`moved`,
/// its edge ids) the reverse edge of a symmetric relationship, and that edge
/// states what the mover `m` states ([`states_the_same_sql`]).
fn reverse_twin_moved_sql(folded: &str, symmetric: &str, moved: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM edges t \
                  WHERE t.id = ANY({moved}) AND t.source_id = m.target_id \
                    AND lower(m.relationship) = ANY({symmetric}) AND {})",
        states_the_same_sql("t", "m", folded)
    )
}

/// The columns [`states_the_same_sql`] and the re-points read from a mover.
/// `keys_bba`: a live BBA of a claim at one of its ends is keyed on it (named
/// by claim, which is what `mass_functions` is indexed on).
const MOVER_COLUMNS: &str = "id, source_id, target_id, relationship, visibility, \
                             owner_group_id, co_owner_group_id, candidate_state, created_at, \
                             properties, labels, prov_type, dimension_score, valid_from, \
                             EXISTS (SELECT 1 FROM mass_functions mf \
                                      WHERE mf.claim_id IN (edges.source_id, edges.target_id) \
                                        AND mf.slot_kind = 'edge' AND mf.slot_id = edges.id \
                                        AND mf.retracted_at IS NULL) AS keys_bba";

/// How often [`lock_move_onto`] gives its locks back and starts again.
const MOVE_LOCK_ROUNDS: usize = 5;

/// The locks of a move of `old`'s links onto the current head of the supersedes chain
/// that starts at `new`, before it moves one. Returns that chain, or why it has no
/// single current head. Without a `viewer` the chain is `new` alone.
///
/// The claims come first, in one id order: `old` `FOR UPDATE`, so that no link lands on
/// it afterwards, every claim of the chain `FOR SHARE` and the claims of the links `FOR
/// KEY SHARE`. A seal or a retirement of one of them holds it while it asks for the
/// next.
///
/// Then the link locks ([`lock_links_moved_onto`]). A link writer holds its own while it
/// asks for its claims' rows, so they are never waited for with a row held: when one is
/// taken, the rows are given back (a savepoint), the lock is waited for alone, and all of
/// it starts again. So it does when the head was replaced in between. The last round
/// waits, and leaves a deadlock to the database.
async fn lock_move_onto(
    conn: &mut sqlx::PgConnection,
    viewer: Option<&crate::visibility::Viewer>,
    old: Uuid,
    new: Uuid,
) -> Result<Result<Vec<Uuid>, String>, DbError> {
    use sqlx::Acquire;
    let mut again = MOVE_LOCK_ROUNDS;
    loop {
        again -= 1;
        let chain = match viewer {
            Some(viewer) => {
                match canonical_chain(&mut *conn, viewer, new, ChainLock::None).await? {
                    Ok(chain) => chain,
                    Err(why) => return Ok(Err(why)),
                }
            }
            None => vec![new],
        };
        let mut rows = conn.begin().await?;
        crate::repos::edge::EdgeRepository::lock_claims_of_unmark_conn(&mut rows, old, &chain)
            .await?;
        let now = match viewer {
            Some(viewer) => canonical_chain(&mut rows, viewer, new, ChainLock::ForShare).await?,
            None => Ok(chain.clone()),
        };
        if again > 0 && now.as_ref() != Ok(&chain) {
            rows.rollback().await?;
            continue;
        }
        if let Ok(chain) = &now {
            let head = chain.last().copied().unwrap_or(new);
            lock_repoint_destination(&mut rows, head).await?;
            if !lock_links_moved_onto(&mut rows, viewer, old, head, again == 0).await? {
                rows.rollback().await?;
                let mut alone = conn.begin().await?;
                lock_links_moved_onto(&mut alone, viewer, old, head, true).await?;
                alone.rollback().await?;
                continue;
            }
        }
        rows.commit().await?;
        return Ok(now);
    }
}

/// The link locks of a supersession cascade that moves `old`'s edges onto
/// `head`: the head's, exclusive, and, SHARED, that of every claim waiting for
/// review at the other end of one of those edges, all in id order. Unless it may
/// `wait`, it answers `false` at the first that another session holds. Without a
/// `viewer`, the head's alone.
///
/// The commit of a waiting claim holds its lock exclusively and gives each of
/// its links its factor; the cascade gives one to each edge it moved
/// (`ClaimRepository::regenerate_superseded_edge_factors_conn`), except to one
/// whose end still waits. So of the two the second must see what the first did:
/// a commit that waited finds the moved edge, and a cascade that waited finds
/// the claim committed.
async fn lock_links_moved_onto(
    conn: &mut sqlx::PgConnection,
    viewer: Option<&crate::visibility::Viewer>,
    old: Uuid,
    head: Uuid,
    wait: bool,
) -> Result<bool, DbError> {
    use crate::repos::edge::EdgeRepository;
    let mut claims = Vec::new();
    if let Some(viewer) = viewer {
        let sql = viewer.splice(
            "SELECT DISTINCT c.id FROM edges e \
               JOIN claims c ON c.id = CASE WHEN e.source_id = $1 THEN e.target_id \
                                            ELSE e.source_id END \
              WHERE (e.source_id = $1 OR e.target_id = $1) \
                AND e.source_type = 'claim' AND e.target_type = 'claim' \
                AND e.valid_to IS NULL AND c.candidate_state = 'candidate' \
                /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(old);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        claims = q.fetch_all(&mut *conn).await?;
    }
    claims.push(head);
    claims.sort_unstable();
    claims.dedup();
    for claim in claims {
        if !wait {
            if !EdgeRepository::try_lock_link_endpoint(&mut *conn, claim, claim == head).await? {
                return Ok(false);
            }
        } else if claim == head {
            EdgeRepository::lock_link_endpoint_for_repoint(&mut *conn, claim).await?;
        } else {
            EdgeRepository::lock_link_endpoints_shared(&mut *conn, &[claim]).await?;
        }
    }
    Ok(true)
}

/// The two edge-migration statements of a supersession, unchecked: the
/// callers ([`ClaimRepository::supersede_conn`],
/// [`ClaimRepository::migrate_superseded_edges_conn`]) establish the privilege
/// and the supersession first.
///
/// Both directions carry the STRENGTHENING relationships forward and leave the
/// WEAKENING ones (`crate::repos::edge::WEAKENING_RELATIONSHIPS` — `refutes`,
/// `contradicts`) attached to the claim they were filed against or by; see the
/// "Edge migration policy" section of [`ClaimRepository::supersede`]'s doc
/// comment for why (issue #398).
///
/// A STEP-LINEAGE supersession (old and new share a non-null
/// `step_lineage_id`: `evolve_step(supersedes)`) also leaves
/// [`STEP_LINEAGE_FROZEN_RELATIONSHIPS`] on the retired step. The rule is
/// derived from the rows, not from a caller flag, because the deferred replay
/// runs this same function knowing nothing of the original caller.
///
/// EVERY supersession leaves its agents'
/// [`STEP_LINEAGE_AGENT_AUTHORSHIP_RELATIONSHIPS`] edges, and any incoming edge
/// carrying the reserved act marker ([`SUPERSEDE_ACT_PROPERTY`]), on the
/// retired claim (ruling R-133, supersede SPEC §5.1). The marker is tested on
/// the incoming re-point only: an act edge points AT the claim it records.
///
/// A supersession of a NON-PUBLIC claim also leaves
/// [`NON_PUBLIC_FROZEN_RELATIONSHIPS`] (`executes`) on it, lineage or not, so a
/// frozen group-private workflow generation keeps its plan (OD-32).
///
/// EVERY supersession leaves the document ingest's own edges on the retired
/// claim ([`INGEST_WRITTEN_FROZEN`]).
///
/// EVERY supersession leaves an edge to or from an execution record
/// ([`EXECUTION_RECORD_ENDPOINT_TYPES`]: `activity`, `span`,
/// `experiment_result`) on the retired claim, in either direction: the
/// execution ran against that version (backlog 4cca5b35).
///
/// A supersession of a workflow STEP also leaves on it, in either direction,
/// every edge to or from an `experiment`
/// ([`STEP_EXECUTION_RECORD_ENDPOINT_TYPES`]) and the execution records stored
/// as claims: every edge whose other endpoint is a claim labelled with one of
/// [`EXECUTION_RECORD_CLAIM_LABELS`], and every
/// [`STEP_EXECUTION_RECORD_RELATIONSHIPS`] edge.
///
/// Neither direction moves an edge onto the replacement when a live edge
/// there already states the same `(source, target, relationship)` fact to
/// every reader of the moved edge ([`live_duplicate_on_destination_sql`],
/// `link_epistemic`'s idempotency rule as the moved edge's own tenancy would
/// see it; backlog c7b9d39f): it stays on the retired claim, as history,
/// instead of becoming a second copy of the fact on the head. Of two edges on
/// the retired claim, one stays the same way only when the other says
/// everything it says to the same readers ([`earlier_mover_states_it_sql`],
/// [`reverse_twin_moved_sql`]; backlog 54ae8f50). A link filed against the
/// head while this runs is serialized by the head's link lock
/// (`EdgeRepository::lock_link_endpoint_for_repoint`): whichever takes it
/// second sees the other's edge.
///
/// Neither direction moves a RETRACTED edge (`valid_to` set): it is history
/// about the retired claim, as the dedup and merge cascades already treat
/// it. Nor a lineage edge in either spelling: `lower(relationship) <>
/// 'supersedes'`, so a legacy upper-case `SUPERSEDES` row stays where it is
/// (supersede SPEC §5.1, K2).
///
/// Neither direction moves a dedup identity edge
/// ([`DUPLICATE_IDENTITY_RELATIONSHIP`] carrying
/// [`DUPLICATE_IDENTITY_PROPERTY`]), as [`repair_marked_duplicate`] does not:
/// it names the claim its duplicate's `supersedes` names, and the un-mark and
/// the index view read it by that pointer. A duplicate of a canonical that is
/// later superseded (or consolidated) therefore keeps its edge to the retired
/// canonical, and stays marked: its un-mark follows the supersession (or
/// merge) to the current canonical and restores the duplicate against that one
/// (operator ruling R-11, [`ClaimRepository::unmark_chain_conn`]).
///
/// `chain` is the recorded replacement first, then each claim that replaced it
/// in turn ([`ClaimRepository::migrate_superseded_edges_to_head_conn`]); the
/// edges move onto its LAST claim, the current head. The supersession's own
/// rules (the step-lineage classification) read the recorded pair, and an edge
/// between the retired claim and any claim of the chain is left where it is,
/// as the self-loop guard leaves one with the replacement. Every other caller
/// passes `&[new]`.
async fn migrate_superseded_edges(
    conn: &mut sqlx::PgConnection,
    old_uuid: Uuid,
    chain: &[Uuid],
) -> Result<SupersedeEdgeMigration, DbError> {
    let (Some(&new_uuid), Some(&onto)) = (chain.first(), chain.last()) else {
        return Err(DbError::InvalidData {
            reason: format!("no replacement named for {old_uuid}; refusing to migrate its edges"),
        });
    };
    // The incoming re-point below can move a workflow's `executes` edge onto
    // `onto`'s step lineage: serialize with an `evolve_step` of that lineage.
    // The workflows of the links it moves come before any claim row.
    crate::repos::edge::EdgeRepository::lock_plans_of_links_conn(&mut *conn, &[old_uuid, onto])
        .await?;
    lock_repoint_destination(&mut *conn, onto).await?;
    // Then with every link writer that names `onto` (row, lineage key, link
    // key: the row first, so a cascade queued behind an `evolve_step` of
    // `onto` holds no key the evolve's own links need).
    crate::repos::edge::EdgeRepository::lock_link_endpoint_for_repoint(&mut *conn, onto).await?;
    let weakening: Vec<String> = crate::repos::edge::WEAKENING_RELATIONSHIPS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    // Is this a step-lineage supersession? Both rows must carry the SAME
    // lineage: a plain supersede of a step writes a successor with no
    // `step_lineage_id` (supersede_act_conn's INSERT omits it), so the lineage
    // rule does not apply to it; its `executes` still moves unless the old
    // claim is non-public (`NON_PUBLIC_FROZEN_RELATIONSHIPS`, below).
    let step_lineage: bool = sqlx::query_scalar(
        r#"-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection; this read classifies the supersession the mutation below carries out.
        SELECT EXISTS (
            SELECT 1 FROM claims o JOIN claims n ON n.id = $1
             WHERE o.id = $2
               AND o.step_lineage_id IS NOT NULL
               AND n.step_lineage_id = o.step_lineage_id)"#,
    )
    .bind(new_uuid)
    .bind(old_uuid)
    .fetch_one(&mut *conn)
    .await?;
    let step_lineage_set = |set: &[&str]| -> Vec<String> {
        if step_lineage {
            set.iter().map(|s| (*s).to_string()).collect()
        } else {
            Vec::new()
        }
    };
    let mut frozen = step_lineage_set(STEP_LINEAGE_FROZEN_RELATIONSHIPS);
    for rel in non_public_frozen_relationships(&mut *conn, old_uuid).await? {
        if !frozen.contains(&rel) {
            frozen.push(rel);
        }
    }
    // An agent's authorship stays on the claim it authored in every
    // supersession, lineage or not (ruling R-133; see the constant's doc).
    let agent_authorship: Vec<String> = STEP_LINEAGE_AGENT_AUTHORSHIP_RELATIONSHIPS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    // A supersession's own act edge (backlog 73085534) records who
    // wrote the claim it points at, so it stays on that claim when the claim
    // is itself superseded: carried onto the successor it would credit the
    // earlier actor with a claim it never wrote and strip the retired claim of
    // the record of its writer. It is told apart by its reserved marker
    // (`SUPERSEDE_ACT_PROPERTY`, $7), never by `tool`, which any edge writer
    // can spell, and the marker alone decides (supersede SPEC §5.2 rule 2):
    // an incoming edge carrying it stays whatever its source.
    let act_tools: Vec<String> = SUPERSEDE_ACT_TOOLS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    // Experiments, and execution records stored as claims, stay on the STEP
    // they ran (see `EXECUTION_RECORD_CLAIM_LABELS`). Read before the re-points
    // below, which can move the `executes` edge that marks the step.
    let steps = retired_steps(&mut *conn, &[old_uuid], chain).await?;
    let (record_labels, record_relationships, step_record_types) =
        step_record_sets(!steps.is_empty());

    // An execution record stays on the claim version it executed, in every
    // supersession (see the constant's doc).
    let execution_records: Vec<String> = EXECUTION_RECORD_ENDPOINT_TYPES
        .iter()
        .map(|s| (*s).to_string())
        .chain(step_record_types)
        .collect();

    // Migrate incoming edges: redirect edges pointing TO old claim to point
    // to new claim. `NOT (source_type = 'claim' AND source_id = ANY($10))` is
    // mark_duplicate's self-loop guard, carried over so the two replacement
    // paths share one rule (over the whole chain: see the doc comment); see
    // the doc comment for the one shape that reaches it here.
    let folded: Vec<String> = epigraph_core::edge::relationships::CASE_FOLDED_RELATIONSHIPS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let symmetric: Vec<String> = epigraph_core::edge::relationships::SYMMETRIC_CLAIM_RELATIONSHIPS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    crate::repos::edge::EdgeRepository::lock_claims_of_links_conn(&mut *conn, &[old_uuid, onto])
        .await?;
    crate::repos::edge::EdgeRepository::lock_links_between_claims_conn(&mut *conn, &[old_uuid])
        .await?;
    let retarget_sql = format!(
        "WITH movers AS MATERIALIZED (\
         SELECT {MOVER_COLUMNS} FROM edges \
         WHERE target_id = $2 AND target_type = 'claim' \
           AND valid_to IS NULL \
           AND lower(relationship) <> 'supersedes' \
           AND NOT (relationship = ANY($3)) \
           AND NOT (relationship = ANY($4)) \
           AND NOT (source_type = 'agent' AND relationship = ANY($5)) \
           AND NOT COALESCE(properties->>$7 = ANY($6), false) \
           AND NOT (source_type = 'claim' AND source_id = ANY($10)) \
           AND NOT (relationship = 'same_as' AND properties ? 'dedup') \
           AND NOT (properties ? $8 OR labels @> ARRAY[$9]::text[]) \
           AND NOT (source_type = ANY($11)) \
           AND NOT (relationship = ANY($15)) \
           AND NOT (source_type = 'claim' \
                    AND EXISTS (SELECT 1 FROM claims r \
                                 WHERE r.id = edges.source_id AND r.labels && $14)) \
           AND NOT {} \
           ORDER BY id FOR UPDATE) \
         UPDATE edges SET target_id = $1 FROM movers m \
          WHERE edges.id = m.id AND NOT {} \
         RETURNING edges.id",
        live_duplicate_on_destination_sql("source_id", true, "$12", "$13", None),
        earlier_mover_states_it_sql("source_id", "$12"),
    );
    let retargeted: Vec<Uuid> = sqlx::query_scalar(&retarget_sql)
        .bind(onto)
        .bind(old_uuid)
        .bind(&weakening)
        .bind(&frozen)
        .bind(&agent_authorship)
        .bind(&act_tools)
        .bind(SUPERSEDE_ACT_PROPERTY)
        .bind(INGEST_WRITTEN_FROZEN)
        .bind(INGEST_WRITTEN_FROZEN_LABEL)
        .bind(chain)
        .bind(&execution_records)
        .bind(&folded)
        .bind(&symmetric)
        .bind(&record_labels)
        .bind(&record_relationships)
        .fetch_all(&mut *conn)
        .await?;

    // Migrate outgoing edges: redirect edges FROM old claim to come from new claim
    let resource_sql = format!(
        "WITH movers AS MATERIALIZED (\
         SELECT {MOVER_COLUMNS} FROM edges \
         WHERE source_id = $2 AND source_type = 'claim' \
           AND valid_to IS NULL \
           AND lower(relationship) <> 'supersedes' \
           AND NOT (relationship = ANY($3)) \
           AND NOT (relationship = ANY($4)) \
           AND NOT (target_type = 'claim' AND target_id = ANY($5)) \
           AND NOT (relationship = 'same_as' AND properties ? 'dedup') \
           AND NOT (target_type = ANY($6)) \
           AND NOT (relationship = ANY($10)) \
           AND NOT (target_type = 'claim' \
                    AND EXISTS (SELECT 1 FROM claims r \
                                 WHERE r.id = edges.target_id AND r.labels && $9)) \
           AND NOT {} \
           ORDER BY id FOR UPDATE) \
         UPDATE edges SET source_id = $1 FROM movers m \
          WHERE edges.id = m.id AND NOT {} AND NOT {} \
         RETURNING edges.id",
        live_duplicate_on_destination_sql("target_id", false, "$7", "$8", Some("$11")),
        earlier_mover_states_it_sql("target_id", "$7"),
        reverse_twin_moved_sql("$7", "$8", "$11"),
    );
    let resourced: Vec<Uuid> = sqlx::query_scalar(&resource_sql)
        .bind(onto)
        .bind(old_uuid)
        .bind(&weakening)
        .bind(&frozen)
        .bind(chain)
        .bind(&execution_records)
        .bind(&folded)
        .bind(&symmetric)
        .bind(&record_labels)
        .bind(&record_relationships)
        .bind(&retargeted)
        .fetch_all(&mut *conn)
        .await?;

    record_moved_steps(&mut *conn, &steps, new_uuid).await?;
    Ok(SupersedeEdgeMigration {
        retargeted,
        resourced,
    })
}
