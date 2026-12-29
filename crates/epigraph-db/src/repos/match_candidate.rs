//! Repository for `match_candidates` (cross-source matcher review queue).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::edge::EdgeRepository;
use crate::repos::edge_signature::EdgeSigningKey;

/// The key of `match_candidates.features` under which the matcher keeps what a
/// stored verdict was given on. It is the matcher's own note, not a feature:
/// [`MatchCandidateRow`] leaves it out, and only
/// [`MatchCandidateRepo::open_verdicts`] reads it.
pub const VERDICT_BASIS_KEY: &str = "verdict_basis";

/// The key of `match_candidates.features` under which the matcher keeps what it
/// asked when the verifier, asked about the pair alone, gave no verdict on it.
/// It is no verdict, and says nothing about the pair's status. Like
/// [`VERDICT_BASIS_KEY`] it is the matcher's own note, read by
/// [`MatchCandidateRepo::declined`]; a reader of the row sees
/// [`MatchCandidateRow::verifier_declined`]. Empty where a claim of the pair is
/// sealed: the pair was declined, and nothing made from its text is kept.
pub const DECLINED_BASIS_KEY: &str = "declined_basis";

/// The key of `match_candidates.features` under which the matcher keeps what it
/// asked when the call about the pair, or about one of its claims, failed on a
/// verifier that works, with the number of failures counted and the time of the
/// last one: `{"digest": ..., "runs": n, "at": ...}`. A note without `at` is an
/// old one, of unknown age. The digest is empty where a claim of the pair is
/// sealed. Like [`DECLINED_BASIS_KEY`] it is no verdict.
/// [`MatchCandidateRepo::failed`] reads it; a reader of the row sees [`MatchCandidateRow::verifier_failed`]. A row
/// has one of the two notes at most.
pub const FAILED_BASIS_KEY: &str = "failed_basis";

/// Failures counted against a pair ([`MatchCandidateRepo::note_failed`]), from
/// which on it is parked: it rests for [`PARKED_DAYS`] after each, and holds none
/// of its claims back. Before that it rests for an hour, so that trouble of a few
/// minutes is one failure, however many runs it lasts.
pub const FAILED_RUNS_BEFORE_PARKING: i32 = 3;

/// How long a parked pair rests, in days: as long as the default sweep leaves a
/// scanned claim alone.
pub const PARKED_DAYS: i32 = 7;

/// When the last failure on candidate `m` was counted. Long ago, for a note that
/// does not say.
fn failed_at_sql() -> String {
    format!("COALESCE((m.features -> '{FAILED_BASIS_KEY}' ->> 'at')::timestamptz, '-infinity')")
}

/// Whether the pair of candidate `m`, which has a failure note, rests.
fn resting_sql() -> String {
    format!(
        "({} > now() - CASE
            WHEN (m.features -> '{FAILED_BASIS_KEY}' ->> 'runs')::int >= {FAILED_RUNS_BEFORE_PARKING}
            THEN interval '{PARKED_DAYS} days' ELSE interval '1 hour' END)",
        failed_at_sql()
    )
}

/// The `features` column as stored.
#[derive(sqlx::Type)]
#[sqlx(transparent)]
struct StoredFeatures(serde_json::Value);

impl From<StoredFeatures> for serde_json::Value {
    fn from(StoredFeatures(mut features): StoredFeatures) -> Self {
        if let Some(map) = features.as_object_mut() {
            map.remove(VERDICT_BASIS_KEY);
            map.remove(DECLINED_BASIS_KEY);
            map.remove(FAILED_BASIS_KEY);
        }
        features
    }
}

/// Whether the `features` column carries [`DECLINED_BASIS_KEY`].
#[derive(sqlx::Type)]
#[sqlx(transparent)]
struct DeclinedNote(serde_json::Value);

impl From<DeclinedNote> for bool {
    fn from(DeclinedNote(features): DeclinedNote) -> Self {
        features.get(DECLINED_BASIS_KEY).is_some()
    }
}

/// Whether the `features` column carries [`FAILED_BASIS_KEY`].
#[derive(sqlx::Type)]
#[sqlx(transparent)]
struct FailedNote(serde_json::Value);

impl From<FailedNote> for bool {
    fn from(FailedNote(features): FailedNote) -> Self {
        features.get(FAILED_BASIS_KEY).is_some()
    }
}

/// What [`MatchCandidateRepo::note_failed`] has noted on a candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedPair {
    /// What the verifier was asked.
    pub digest: String,
    /// The failures counted.
    pub runs: i32,
    /// It is too soon to ask again.
    pub resting: bool,
}

/// The verdict of a candidate nobody has decided, with the matcher's note of
/// what it was given on.
#[derive(Debug, Clone)]
pub struct OpenVerdict {
    pub verdict: String,
    pub rationale: Option<String>,
    pub basis: serde_json::Value,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct MatchCandidateRow {
    pub id: Uuid,
    pub claim_a: Uuid,
    pub claim_b: Uuid,
    pub score: f32,
    /// The scorer's features, without [`VERDICT_BASIS_KEY`],
    /// [`DECLINED_BASIS_KEY`] and [`FAILED_BASIS_KEY`].
    #[sqlx(try_from = "StoredFeatures")]
    pub features: serde_json::Value,
    /// The verifier was last asked about this pair and gave no verdict. A
    /// verdict on the row is from before that, about texts or by a verifier that
    /// may have changed, and [`MatchCandidateRepo::promote_if_pending`] refuses the
    /// candidate until it has a new one.
    #[sqlx(rename = "features", try_from = "DeclinedNote")]
    #[serde(default)]
    pub verifier_declined: bool,
    /// The last call to the verifier about this pair or one of its claims failed,
    /// so the pair is not compared. As with `verifier_declined`, a verdict on the
    /// row is from before that, and [`MatchCandidateRepo::promote_if_pending`] refuses the candidate
    /// until it has a new one.
    #[sqlx(rename = "features", try_from = "FailedNote")]
    #[serde(default)]
    pub verifier_failed: bool,
    pub verifier_verdict: Option<String>,
    pub verifier_rationale: Option<String>,
    pub status: String,
    pub matcher_run_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<Uuid>,
}

/// The `properties->>'level'` values (after `btrim`) of a STRUCTURAL claim:
/// a document's thesis (0), a section (1) or a paragraph (2), the levels
/// `ingest_document` writes above the level-3 atoms (backlog 642a3c93).
///
/// A structural node is never a cross-source match: two papers that share a
/// generic heading ("Introduction", "Methods") or a boilerplate paragraph
/// would be tied through it, and a matcher edge between them asserts that
/// the two documents corroborate each other. The cross-source matcher reads
/// this one list for both of its gates: candidate generation drops a pair
/// with a structural endpoint (`epigraph-engine` `matching::blocker`, and
/// the sweep's seed selection in `epigraph-cli` `cross_source_recent`), and
/// [`MatchCandidateRepo::promote_if_pending_conn`] refuses to promote one
/// ([`DecideOutcome::StructuralEndpoint`]). Bind it as `text[]` and compare
/// `btrim(properties->>'level') = ANY(...)`: a level stored as the JSON
/// number `2` or the string `"2"` reads the same, and a non-numeric level is
/// not structural (no cast that could fail on it).
pub const STRUCTURAL_LEVELS: [&str; 3] = ["0", "1", "2"];

/// The named code of the refusal to promote a candidate with a structural
/// endpoint ([`DecideOutcome::StructuralEndpoint`]): MCP
/// `decide_match_candidate` carries it in `data.code` and opens its message
/// with it; the HTTP decide route carries it in `details.code`.
pub const STRUCTURAL_ENDPOINT: &str = "STRUCTURAL_ENDPOINT";

/// The named code of the refusal to promote a candidate that the verifier
/// declined when it was last asked ([`DecideOutcome::VerifierDeclined`]),
/// carried like [`STRUCTURAL_ENDPOINT`].
pub const VERIFIER_DECLINED: &str = "VERIFIER_DECLINED";

/// The named code of the refusal to promote a candidate whose last call to the
/// verifier failed ([`DecideOutcome::VerifierFailed`]), carried like
/// [`STRUCTURAL_ENDPOINT`].
pub const VERIFIER_FAILED: &str = "VERIFIER_FAILED";

/// Result of [`MatchCandidateRepo::upsert`].
#[derive(Debug, Clone)]
pub struct UpsertOutcome {
    pub id: Uuid,
    /// The verdict on the row *after* the statement ran. Compare against the
    /// verdict the caller attempted to write: a mismatch means the row was
    /// already decided and the gate preserved the decided verdict.
    pub verifier_verdict: Option<String>,
    /// The rationale on the row after the statement ran. `None` although the
    /// caller gave one: a claim of the pair is sealed, and no words about it are
    /// stored (migration 542). A caller that repeats the words elsewhere repeats
    /// these.
    pub verifier_rationale: Option<String>,
    /// The row was already decided (`decided_at` set) when the statement ran,
    /// so its `status` and verdict stand as the decision left them. A caller
    /// must write no edge for such a row: the decide and retire writers own it.
    pub decided: bool,
}

impl UpsertOutcome {
    /// True when `attempted` was a real verdict that the gate refused to store.
    /// `None` (pair not verified this pass) is never a suppression.
    pub fn verdict_write_suppressed(&self, attempted: Option<&str>) -> bool {
        match attempted {
            Some(a) => self.verifier_verdict.as_deref() != Some(a),
            None => false,
        }
    }
}

/// Outcome of a conditional decide ([`MatchCandidateRepo::promote_if_pending_conn`],
/// [`MatchCandidateRepo::reject_if_pending`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecideOutcome {
    /// The candidate was `pending` and is now decided.
    Decided,
    /// The candidate was no longer `pending` when the write ran: decided by a
    /// concurrent caller after this one read it. Nothing was written.
    /// `status` is the candidate's status as read after the refused write.
    AlreadyDecided { status: String },
    /// Promote only: the candidate is still `pending`, but its
    /// `verifier_verdict` is no longer the one the caller resolved the edge's
    /// polarity from (a matcher re-score landed in between). Nothing was
    /// written. `verdict` is the candidate's verdict as read after the refused
    /// write.
    VerdictChanged { verdict: Option<String> },
    /// Promote only: an endpoint of the candidate is a structural claim (a
    /// `properties.level` in [`STRUCTURAL_LEVELS`]), which is never a
    /// cross-source match. Nothing was written and the row stays as it was;
    /// the remedy is to reject it. `claim_ids` are the structural endpoints,
    /// sorted.
    StructuralEndpoint { claim_ids: Vec<Uuid> },
    /// Promote only: the verifier was last asked about the pair and gave no verdict
    /// ([`MatchCandidateRow::verifier_declined`]), so no polarity is known for the
    /// edge; a verdict from before says nothing about the claims as they are. Nothing was written and the
    /// row stays `pending`: it can be rejected, or promoted once it has a
    /// new verdict.
    VerifierDeclined,
    /// Promote only: the last call to the verifier about the pair or one of its
    /// claims failed ([`MatchCandidateRow::verifier_failed`]). Refused like
    /// [`Self::VerifierDeclined`], with the same ways on.
    VerifierFailed,
}

/// What [`MatchCandidateRepo::retire`] actually removed.
///
/// Every count is reported rather than summed into one number so a caller can
/// tell "there was no promotion to undo" (all zero) from "the edge went but its
/// factor was already gone" — the two look identical if only the edge count is
/// surfaced, and the second is the orphan-factor state this method exists to
/// prevent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetirementOutcome {
    /// The candidate's status before the retirement flipped it to `stale`.
    pub previous_status: String,
    /// Both endpoints of the retired pair: the claims whose belief the
    /// retirement cascade (`admin_cascade::apply_match_retire`) re-derives
    /// when the retirement withdrew anything.
    pub affected_claims: Vec<Uuid>,
    pub edges_retracted: u64,
    pub factors_deleted: u64,
    pub bp_messages_deleted: u64,
    /// Edge-keyed BBAs removed. Structurally 0 on today's promote path — see
    /// [`MatchCandidateRepo::retire`] for why the statement runs anyway.
    pub bbas_invalidated: u64,
    /// The retracted edges, captured before `valid_to` was closed.
    ///
    /// Retained as a convenience snapshot, NOT as an undo record — retraction is
    /// reversible and the rows survive, so the authoritative record is now the
    /// `edges` table itself (`SELECT ... WHERE valid_to IS NOT NULL`). Before the
    /// switch from DELETE this field was load-bearing, because the promotion's
    /// provenance (`candidate_id`, `score`, `features`, `verifier_verdict`,
    /// `decided_by`) existed nowhere else afterwards.
    pub retracted_edges: Vec<RetiredEdge>,
}

/// One matcher edge as it existed immediately before
/// [`MatchCandidateRepo::retire`] deleted it — enough to reconstruct the row.
#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct RetiredEdge {
    pub edge_id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relationship: String,
    pub properties: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct MatchCandidateRepo {
    pool: PgPool,
}

impl MatchCandidateRepo {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Insert or update a candidate. Caller MUST pass `claim_a < claim_b`.
    ///
    /// A row that has already been *decided* (`decided_at IS NOT NULL`) keeps
    /// its `status` **and its verifier verdict/rationale**: the nightly matcher
    /// re-touches most pairs every run and always upserts `pending`, so an
    /// unguarded `status = EXCLUDED.status` silently reverts operator rulings
    /// days after the fact. Matcher telemetry (`score`, `features`,
    /// `matcher_run_id`) still refreshes — those describe the *pair*, not the
    /// *decision*.
    ///
    /// The discriminator is `decided_at`, not `status != 'pending'`, because
    /// only the decide and retire writers ([`Self::set_status`],
    /// [`Self::promote_if_pending_conn`], [`Self::reject_if_pending`] and the
    /// retirement's `mark_retired_on`) write `decided_at`, while the matcher
    /// itself writes `status = 'rejected'` with `decided_at` NULL. Keying on status would
    /// freeze matcher-set rejections forever and defeat re-scoring.
    ///
    /// `verifier_verdict` / `verifier_rationale` are written **here**, in the
    /// same statement and under the same guard, rather than by a follow-up
    /// `UPDATE` in the engine's policy layer. Two separate statements meant two
    /// separate guards: the status guard above landed while the verdict write
    /// stayed unconditional, so a re-scan preserved the operator's ruling but
    /// destroyed the verdict that ruling was based on. That stopped being
    /// merely an audit-trail loss once `promotion_disposition_for_column` made
    /// `verifier_verdict` determine the polarity of the edge a promotion
    /// writes. Folding them also removes the window *between* the two
    /// statements, during which a concurrent operator tap could read a verdict
    /// that was about to be overwritten.
    ///
    /// A re-score of a still-`pending` row can still land between a promote's
    /// read and its write; [`Self::promote_if_pending_conn`] is conditional on the
    /// verdict the promote read, so that promote is refused
    /// ([`DecideOutcome::VerdictChanged`]) rather than writing an edge whose
    /// polarity the row no longer supports.
    ///
    /// The two verdict columns are gated together on purpose: freezing one
    /// without the other yields a row whose rationale describes a verdict it no
    /// longer carries, which is worse than either alone.
    ///
    /// `verdict`/`rationale` of `None` mean "this pair was not verified on this
    /// pass" and leave any existing values intact (hence `COALESCE`) — they do
    /// not mean "erase what is there".
    ///
    /// Returns the row id, whether the row was already decided, and the
    /// verdict **as actually persisted**. When that
    /// differs from the `verdict` argument, the gate suppressed the write;
    /// callers surface that as telemetry rather than an error, because a
    /// 1000-candidate sweep must not abort on a routine expected condition.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert(
        &self,
        claim_a: Uuid,
        claim_b: Uuid,
        score: f32,
        features: serde_json::Value,
        status: &str,
        run_id: Option<Uuid>,
        verdict: Option<&str>,
        rationale: Option<&str>,
    ) -> sqlx::Result<UpsertOutcome> {
        let mut conn = self.pool.acquire().await?;
        Self::upsert_conn(
            &mut conn, claim_a, claim_b, score, features, status, run_id, verdict, rationale,
        )
        .await
    }

    /// [`Self::upsert`] on a connection the caller owns, so the matcher can
    /// write the candidate and its edge on ONE transaction. The row stays
    /// locked until that transaction ends, so a concurrent decide or
    /// retirement waits for both. The pool form above delegates here, so there
    /// is one statement.
    ///
    /// A caller that brings neither a rationale nor a note in `features` must
    /// lock both claims (`FOR KEY SHARE`, in id order) first: the row may hold a
    /// rationale that is kept, and migration 542's trigger then locks the claims
    /// after the row, against the order of a seal.
    ///
    /// # Errors
    /// The statement's error.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_conn(
        conn: &mut sqlx::PgConnection,
        claim_a: Uuid,
        claim_b: Uuid,
        score: f32,
        features: serde_json::Value,
        status: &str,
        run_id: Option<Uuid>,
        verdict: Option<&str>,
        rationale: Option<&str>,
    ) -> sqlx::Result<UpsertOutcome> {
        debug_assert!(claim_a < claim_b, "callers must pass canonical order");
        let (id, verifier_verdict, verifier_rationale, decided): (
            Uuid,
            Option<String>,
            Option<String>,
            bool,
        ) = sqlx::query_as(
            "INSERT INTO match_candidates
                (claim_a, claim_b, score, features, status, matcher_run_id,
                 verifier_verdict, verifier_rationale)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (claim_a, claim_b) DO UPDATE SET
                score = EXCLUDED.score,
                features = EXCLUDED.features,
                status = CASE
                    WHEN match_candidates.decided_at IS NOT NULL
                    THEN match_candidates.status
                    ELSE EXCLUDED.status
                END,
                matcher_run_id = EXCLUDED.matcher_run_id,
                verifier_verdict = CASE
                    WHEN match_candidates.decided_at IS NOT NULL
                    THEN match_candidates.verifier_verdict
                    ELSE COALESCE(EXCLUDED.verifier_verdict,
                                  match_candidates.verifier_verdict)
                END,
                verifier_rationale = CASE
                    WHEN match_candidates.decided_at IS NOT NULL
                    THEN match_candidates.verifier_rationale
                    ELSE COALESCE(EXCLUDED.verifier_rationale,
                                  match_candidates.verifier_rationale)
                END
             -- decided_at / decided_by are deliberately absent from this SET
             -- list: omitted columns are left untouched by ON CONFLICT, which
             -- is exactly the desired behaviour. Do not add them.
             RETURNING id, verifier_verdict, verifier_rationale, decided_at IS NOT NULL",
        )
        .bind(claim_a)
        .bind(claim_b)
        .bind(score)
        .bind(Json(features))
        .bind(status)
        .bind(run_id)
        .bind(verdict)
        .bind(rationale)
        .fetch_one(&mut *conn)
        .await?;
        Ok(UpsertOutcome {
            id,
            verifier_verdict,
            verifier_rationale,
            decided,
        })
    }

    /// Clear the verifier's words from every candidate of `sealed`: the
    /// rationale, [`VERDICT_BASIS_KEY`], and the digest of the claims' text in
    /// [`DECLINED_BASIS_KEY`] and [`FAILED_BASIS_KEY`]. Those two notes stay, so
    /// [`Self::promote_if_pending_conn`] refuses the pair as before. The verdict,
    /// the score, the status and the scorer's features stay. Then the same words
    /// from the links the matcher wrote ([`clear_link_words_conn`]). The number of
    /// candidates and links that held any; none on a second call.
    ///
    /// For the seal, on its connection, after it locked the claims. The
    /// candidates are locked in id order, so two seals that share some do not
    /// meet in a deadlock. Migration 542's trigger keeps a later write from
    /// putting the words back.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn clear_words_of_sealed_conn(
        conn: &mut sqlx::PgConnection,
        sealed: &[Uuid],
    ) -> sqlx::Result<u64> {
        let done = sqlx::query(
            "WITH held AS MATERIALIZED (
                 SELECT m.id FROM match_candidates m
                 WHERE (m.claim_a = ANY($1) OR m.claim_b = ANY($1))
                   AND (m.verifier_rationale IS NOT NULL
                        OR m.features ? $2::text
                        OR m.features ->> $3::text <> ''
                        OR m.features -> $4::text ->> 'digest' <> '')
                 ORDER BY m.id FOR UPDATE
             )
             UPDATE match_candidates m
                SET verifier_rationale = NULL,
                    features = m.features - ARRAY[$2, $3, $4]
                        || CASE WHEN m.features ? $3
                                THEN jsonb_build_object($3, '') ELSE '{}'::jsonb END
                        || CASE WHEN m.features ? $4
                                THEN jsonb_build_object($4, jsonb_strip_nulls(jsonb_build_object(
                                        'digest', '',
                                        'runs', m.features -> $4 -> 'runs',
                                        'at', m.features -> $4 -> 'at')))
                                ELSE '{}'::jsonb END
               FROM held WHERE m.id = held.id",
        )
        .bind(sealed)
        .bind(VERDICT_BASIS_KEY)
        .bind(DECLINED_BASIS_KEY)
        .bind(FAILED_BASIS_KEY)
        .execute(&mut *conn)
        .await?;
        Ok(done.rows_affected() + clear_link_words_conn(conn, sealed).await?)
    }

    /// Which of `pairs` (each `(least, greatest)`, as the table stores them)
    /// have a candidate that is already decided (`decided_at` set, the
    /// discriminator [`Self::upsert`] freezes on). The matcher asks before it
    /// spends a verifier call: an answer about such a pair could change
    /// nothing.
    ///
    /// # Errors
    /// The query's error.
    pub async fn decided_pairs(
        &self,
        pairs: &[(Uuid, Uuid)],
    ) -> sqlx::Result<std::collections::HashSet<(Uuid, Uuid)>> {
        let (a, b): (Vec<Uuid>, Vec<Uuid>) = pairs.iter().copied().unzip();
        let decided: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT m.claim_a, m.claim_b
             FROM match_candidates m
             JOIN unnest($1::uuid[], $2::uuid[]) AS p(a, b)
               ON m.claim_a = p.a AND m.claim_b = p.b
             WHERE m.decided_at IS NOT NULL",
        )
        .bind(&a)
        .bind(&b)
        .fetch_all(&self.pool)
        .await?;
        Ok(decided.into_iter().collect())
    }

    /// The stored verdicts of those of `pairs` (each `(least, greatest)`) whose
    /// candidate is undecided and carries [`VERDICT_BASIS_KEY`].
    ///
    /// # Errors
    /// The query's error.
    pub async fn open_verdicts(
        &self,
        pairs: &[(Uuid, Uuid)],
    ) -> sqlx::Result<std::collections::HashMap<(Uuid, Uuid), OpenVerdict>> {
        let (a, b): (Vec<Uuid>, Vec<Uuid>) = pairs.iter().copied().unzip();
        let rows: Vec<(Uuid, Uuid, String, Option<String>, serde_json::Value)> = sqlx::query_as(
            "SELECT m.claim_a, m.claim_b, m.verifier_verdict, m.verifier_rationale,
                    m.features -> $3
             FROM match_candidates m
             JOIN unnest($1::uuid[], $2::uuid[]) AS p(a, b)
               ON m.claim_a = p.a AND m.claim_b = p.b
             WHERE m.decided_at IS NULL
               AND m.verifier_verdict IS NOT NULL
               AND m.features -> $3 IS NOT NULL",
        )
        .bind(&a)
        .bind(&b)
        .bind(VERDICT_BASIS_KEY)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(a, b, verdict, rationale, basis)| {
                let open = OpenVerdict {
                    verdict,
                    rationale,
                    basis,
                };
                ((a, b), open)
            })
            .collect())
    }

    /// Note on the candidate of `(claim_a, claim_b)` (in canonical order) that
    /// the verifier gave no verdict when asked what `digest` stands for.
    ///
    /// A pair without a candidate gets a `pending` one without a verdict. On an
    /// undecided candidate only the note is written, in place of one by
    /// [`Self::note_failed`]: its status, verdict, rationale and score stay. A decided candidate is left alone. The next
    /// verdict on the pair ([`Self::upsert`]) removes the note.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn note_declined(
        &self,
        (claim_a, claim_b): (Uuid, Uuid),
        score: f32,
        mut features: serde_json::Value,
        run_id: Uuid,
        digest: &str,
    ) -> sqlx::Result<()> {
        debug_assert!(claim_a < claim_b, "callers must pass canonical order");
        features[DECLINED_BASIS_KEY] = digest.into();
        sqlx::query(
            "INSERT INTO match_candidates
                (claim_a, claim_b, score, features, status, matcher_run_id)
             VALUES ($1, $2, $3, $4, 'pending', $5)
             ON CONFLICT (claim_a, claim_b) DO UPDATE SET
                features = (match_candidates.features - $7::text)
                           || jsonb_build_object($6::text, EXCLUDED.features -> $6)
             WHERE match_candidates.decided_at IS NULL",
        )
        .bind(claim_a)
        .bind(claim_b)
        .bind(score)
        .bind(Json(features))
        .bind(run_id)
        .bind(DECLINED_BASIS_KEY)
        .bind(FAILED_BASIS_KEY)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The digests noted by [`Self::note_declined`] on the undecided candidates
    /// of `pairs` (each `(least, greatest)`).
    ///
    /// # Errors
    /// The query's error.
    pub async fn declined(
        &self,
        pairs: &[(Uuid, Uuid)],
    ) -> sqlx::Result<std::collections::HashMap<(Uuid, Uuid), String>> {
        let (a, b): (Vec<Uuid>, Vec<Uuid>) = pairs.iter().copied().unzip();
        let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT m.claim_a, m.claim_b, m.features ->> $3
             FROM match_candidates m
             JOIN unnest($1::uuid[], $2::uuid[]) AS p(a, b)
               ON m.claim_a = p.a AND m.claim_b = p.b
             WHERE m.decided_at IS NULL
               AND m.features ->> $3 IS NOT NULL",
        )
        .bind(&a)
        .bind(&b)
        .bind(DECLINED_BASIS_KEY)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(a, b, digest)| ((a, b), digest))
            .collect())
    }

    /// Note on the candidate of `(claim_a, claim_b)` (in canonical order) that a
    /// run's call to the verifier failed when it asked what `digest` stands for,
    /// and return how many failures are counted now. One that follows the last
    /// counted one within an hour is not counted, and leaves the note as it is. A
    /// note about another digest starts again at one. A candidate with a verdict on
    /// `digest` itself is left alone: another run got it while this one's call
    /// failed.
    ///
    /// It writes what [`Self::note_declined`] writes, in place of a note by it.
    /// `None`: the candidate was left alone, for that verdict or because it is
    /// decided.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn note_failed(
        &self,
        (claim_a, claim_b): (Uuid, Uuid),
        score: f32,
        features: serde_json::Value,
        run_id: Uuid,
        digest: &str,
    ) -> sqlx::Result<Option<i32>> {
        debug_assert!(claim_a < claim_b, "callers must pass canonical order");
        sqlx::query_scalar(&format!(
            "INSERT INTO match_candidates AS m
                (claim_a, claim_b, score, features, status, matcher_run_id)
             VALUES ($1, $2, $3, $4::jsonb || jsonb_build_object($6::text,
                jsonb_build_object('digest', $8::text, 'runs', 1, 'at', now())),
                'pending', $5)
             ON CONFLICT (claim_a, claim_b) DO UPDATE SET
                features = (m.features - $7::text) || jsonb_build_object($6::text, CASE
                    WHEN m.features -> $6 ->> 'digest' IS DISTINCT FROM $8
                    THEN EXCLUDED.features -> $6
                    WHEN {at} > now() - interval '1 hour'
                    THEN m.features -> $6
                    ELSE jsonb_build_object('digest', $8, 'at', now(),
                        'runs', (m.features -> $6 ->> 'runs')::int + 1)
                END)
             WHERE m.decided_at IS NULL
               AND m.features -> $9 ->> 'digest' IS DISTINCT FROM $8
             RETURNING (m.features -> $6 ->> 'runs')::int",
            at = failed_at_sql()
        ))
        .bind(claim_a)
        .bind(claim_b)
        .bind(score)
        .bind(Json(features))
        .bind(run_id)
        .bind(FAILED_BASIS_KEY)
        .bind(DECLINED_BASIS_KEY)
        .bind(digest)
        .bind(VERDICT_BASIS_KEY)
        .fetch_optional(&self.pool)
        .await
    }

    /// What [`Self::note_failed`] noted on the undecided candidates of `pairs`
    /// (each `(least, greatest)`).
    ///
    /// # Errors
    /// The query's error.
    pub async fn failed(
        &self,
        pairs: &[(Uuid, Uuid)],
    ) -> sqlx::Result<std::collections::HashMap<(Uuid, Uuid), FailedPair>> {
        let (a, b): (Vec<Uuid>, Vec<Uuid>) = pairs.iter().copied().unzip();
        let rows: Vec<(Uuid, Uuid, String, i32, bool)> = sqlx::query_as(&format!(
            "SELECT m.claim_a, m.claim_b, m.features -> $3 ->> 'digest',
                    (m.features -> $3 ->> 'runs')::int, {}
             FROM match_candidates m
             JOIN unnest($1::uuid[], $2::uuid[]) AS p(a, b)
               ON m.claim_a = p.a AND m.claim_b = p.b
             WHERE m.decided_at IS NULL
               AND m.features -> $3 IS NOT NULL",
            resting_sql()
        ))
        .bind(&a)
        .bind(&b)
        .bind(FAILED_BASIS_KEY)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(a, b, digest, runs, resting)| {
                let noted = FailedPair {
                    digest,
                    runs,
                    resting,
                };
                ((a, b), noted)
            })
            .collect())
    }

    /// The claims of the undecided candidates with a note by [`Self::note_failed`],
    /// each with whether the pair of one of them may be asked about again.
    ///
    /// # Errors
    /// The query's error.
    pub async fn claims_with_failures(&self) -> sqlx::Result<Vec<(Uuid, bool)>> {
        sqlx::query_as(&format!(
            "SELECT c.id, bool_or(NOT {})
             FROM match_candidates m
             CROSS JOIN LATERAL (VALUES (m.claim_a), (m.claim_b)) AS c(id)
             WHERE m.decided_at IS NULL
               AND m.features -> $1 IS NOT NULL
             GROUP BY c.id",
            resting_sql()
        ))
        .bind(FAILED_BASIS_KEY)
        .fetch_all(&self.pool)
        .await
    }

    pub async fn get(&self, id: Uuid) -> sqlx::Result<MatchCandidateRow> {
        let mut conn = self.pool.acquire().await?;
        Self::get_conn(&mut conn, id).await
    }

    /// [`Self::get`] on a connection the caller owns.
    ///
    /// # Errors
    /// As [`Self::get`]: a candidate that does not exist is `RowNotFound`.
    pub async fn get_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
    ) -> sqlx::Result<MatchCandidateRow> {
        sqlx::query_as("SELECT * FROM match_candidates WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *conn)
            .await
    }

    /// The candidate, or `None` when there is none or `viewer` cannot read BOTH
    /// of its claims: the rule [`Self::list_conn`] lists by, so a decide sees
    /// exactly the candidates its caller can list, and an unreadable one
    /// answers like a missing one.
    ///
    /// Run it on a connection stamped with `viewer`, so row security on the
    /// `claims` joins agrees with the predicate.
    ///
    /// # Errors
    /// Any database error, unmapped.
    pub async fn get_readable_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> sqlx::Result<Option<MatchCandidateRow>> {
        let sql = viewer.splice(
            "SELECT mc.* FROM match_candidates mc
             JOIN claims ca ON ca.id = mc.claim_a
             JOIN claims cb ON cb.id = mc.claim_b
             WHERE mc.id = $1 /* {VISIBILITY:ca} */ /* {VISIBILITY:cb} */",
            2,
        );
        let mut q = sqlx::query_as(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_optional(&mut *conn).await
    }

    pub async fn set_status(&self, id: Uuid, status: &str, by: Option<Uuid>) -> sqlx::Result<()> {
        sqlx::query(
            "UPDATE match_candidates
             SET status = $2, decided_at = now(), decided_by = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(status)
        .bind(by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Reject a candidate only if it is still `pending`: the conditional
    /// write behind the `reject` arm of both decide transports
    /// (`epigraph-mcp` `tools/matching.rs::decide_match_candidate`,
    /// `epigraph-api` `routes/cross_source.rs::decide_candidate`).
    ///
    /// The callers' early "already decided" check reads the row and gates on
    /// the in-memory status, so two concurrent decides can both pass it. The
    /// `AND status = 'pending'` here is what decides the race: under READ
    /// COMMITTED an UPDATE that waited on a concurrent writer's row lock
    /// re-evaluates its WHERE against the committed version, so the loser
    /// matches no row and is refused rather than overwriting a promotion and
    /// orphaning its matcher edge (backlog b3f95bea's end state).
    ///
    /// Not [`Self::set_status`], which stays unconditional: other writers
    /// (and migration 118's MC01 lockdown test) rely on it writing any status.
    ///
    /// # Errors
    /// The query's error; a candidate that does not exist is `RowNotFound`.
    pub async fn reject_if_pending(
        &self,
        id: Uuid,
        by: Option<Uuid>,
    ) -> Result<DecideOutcome, DbError> {
        let mut conn = self.pool.acquire().await?;
        Self::reject_if_pending_conn(&mut conn, id, by).await
    }

    /// [`Self::reject_if_pending`] on a connection the caller owns, which may
    /// already be inside a transaction.
    ///
    /// # Errors
    /// As [`Self::reject_if_pending`].
    pub async fn reject_if_pending_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        by: Option<Uuid>,
    ) -> Result<DecideOutcome, DbError> {
        let rejected = sqlx::query(
            "UPDATE match_candidates
             SET status = 'rejected', decided_at = now(), decided_by = $2
             WHERE id = $1 AND status = 'pending'",
        )
        .bind(id)
        .bind(by)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        if rejected == 1 {
            return Ok(DecideOutcome::Decided);
        }
        let (status, ..) = current_decision(&mut *conn, id).await?;
        Ok(DecideOutcome::AlreadyDecided { status })
    }

    /// Promote a candidate only if it is still `pending`, and write its
    /// matcher edge on the SAME transaction as the status flip.
    ///
    /// Two windows close here, both of which leave a matcher edge that no
    /// candidate decision accounts for:
    ///
    /// - **A concurrent reject.** The flip is conditional on `pending`, exactly
    ///   as in [`Self::reject_if_pending`], so whichever decide commits second
    ///   matches no row and is refused.
    /// - **A concurrent retirement.** The candidate's row lock, taken by the
    ///   flip, is held until the edge INSERT commits, so `mark_retired_on`'s
    ///   `SELECT ... FOR UPDATE` waits for the promotion to finish and then
    ///   retracts its edge. With the two as separate autocommit statements a
    ///   committed `promoted` with its edge still in flight let the retirement
    ///   run first and the edge land afterwards under a `stale` row.
    ///
    /// - **A structural endpoint** (backlog 642a3c93). Before anything is
    ///   written, the candidate's two claims are read for a
    ///   `properties.level` in [`STRUCTURAL_LEVELS`] (thesis, section,
    ///   paragraph); one found refuses the promote with
    ///   [`DecideOutcome::StructuralEndpoint`]. The read runs on the caller's
    ///   connection and sees what that session's row security admits. On the
    ///   request paths that is the decider's stamped transaction, whose
    ///   viewer-filtered `are_all_current` guard has already refused an
    ///   endpoint the caller cannot read.
    ///
    /// - **A concurrent verdict re-score.** The caller resolved `relationship`
    ///   from the `verifier_verdict` it read (`read_verdict`), and
    ///   [`Self::upsert`] may rewrite the verdict of a row that is still
    ///   `pending`. The flip is also conditional on the verdict being
    ///   `read_verdict` (`IS NOT DISTINCT FROM`, so a NULL verdict compares
    ///   equal to NULL); otherwise the promote is refused with
    ///   [`DecideOutcome::VerdictChanged`] instead of recording a polarity the
    ///   row no longer supports.
    ///
    /// A candidate the verifier declined when it was last asked is refused with
    /// [`DecideOutcome::VerifierDeclined`], and one whose last call to it failed
    /// with [`DecideOutcome::VerifierFailed`], in the flip itself, so a note
    /// written after the caller's read counts too.
    ///
    /// The claim pair comes from the row the flip updated (`RETURNING`), not
    /// from the caller. The edge is written by
    /// [`EdgeRepository::create_symmetric_if_absent_signed_conn`], the same
    /// INSERT the promote paths always ran, any-state dedup included, attested
    /// at INSERT by `key` (backlog `dae795f8`): the deciding transport's own
    /// key (the MCP server's, the API's), never the deciding agent's. With
    /// `key = None` the edge is written unsigned. On
    /// `AlreadyDecided`, `VerdictChanged`, `StructuralEndpoint`,
    /// `VerifierDeclined` or `VerifierFailed` nothing is written (the
    /// transaction rolls back).
    ///
    /// # The connection
    ///
    /// The caller owns it, and it may already be inside a transaction (the flip
    /// and the edge then run in a SAVEPOINT of it, and the caller's COMMIT is
    /// what lands them). It must be stamped with the decider: the matcher edge
    /// is a tenancy row, owned by its group-private endpoint's group, or, between
    /// two public claims, by the group that owns the source claim (migration
    /// 482). `edges_tenancy`'s `WITH CHECK` admits it only for a writer of that
    /// group. Anyone else gets the database's refusal (`LNK01` between public
    /// claims), the flip rolls back with it, and the candidate stays `pending`.
    ///
    /// # Errors
    /// The query's error; a candidate that does not exist is `RowNotFound`.
    pub async fn promote_if_pending_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        id: Uuid,
        by: Option<Uuid>,
        read_verdict: Option<&str>,
        relationship: &str,
        properties: serde_json::Value,
    ) -> Result<DecideOutcome, DbError> {
        use sqlx::Acquire;
        let mut tx = conn.begin().await?;
        let structural: Vec<Uuid> = sqlx::query_scalar(
            "SELECT c.id FROM match_candidates m
             JOIN claims c ON c.id IN (m.claim_a, m.claim_b)
             WHERE m.id = $1
               AND btrim(c.properties->>'level') = ANY($2::text[])
             ORDER BY c.id",
        )
        .bind(id)
        .bind(&STRUCTURAL_LEVELS[..])
        .fetch_all(&mut *tx)
        .await?;
        if !structural.is_empty() {
            return Ok(DecideOutcome::StructuralEndpoint {
                claim_ids: structural,
            });
        }
        let pair: Option<(Uuid, Uuid)> = sqlx::query_as(
            "UPDATE match_candidates
             SET status = 'promoted', decided_at = now(), decided_by = $2
             WHERE id = $1 AND status = 'pending'
               AND verifier_verdict IS NOT DISTINCT FROM $3
               AND features -> $4 IS NULL
               AND features -> $5 IS NULL
             RETURNING claim_a, claim_b",
        )
        .bind(id)
        .bind(by)
        .bind(read_verdict)
        .bind(DECLINED_BASIS_KEY)
        .bind(FAILED_BASIS_KEY)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((claim_a, claim_b)) = pair else {
            drop(tx);
            let (status, verdict, declined, failed) = current_decision(&mut *conn, id).await?;
            if status == "pending" {
                if declined {
                    return Ok(DecideOutcome::VerifierDeclined);
                }
                if failed {
                    return Ok(DecideOutcome::VerifierFailed);
                }
                return Ok(DecideOutcome::VerdictChanged { verdict });
            }
            return Ok(DecideOutcome::AlreadyDecided { status });
        };
        EdgeRepository::create_symmetric_if_absent_signed_conn(
            &mut tx,
            key,
            claim_a,
            claim_b,
            relationship,
            properties,
        )
        .await?;
        tx.commit().await?;
        Ok(DecideOutcome::Decided)
    }

    /// Retract a candidate's promotion: retract (close `valid_to` on) every
    /// matcher-created edge between its claim pair, delete the derived records
    /// that hang off those edges, then flip the row to `stale`. One transaction.
    /// The design note on how matcher edges link back to their candidate is
    /// `docs/architecture/match-candidate-edge-provenance.md`.
    ///
    /// # Why this is not `set_status(id, "stale", by)`
    ///
    /// The `edges_auto_factor` AFTER INSERT trigger (migration
    /// `001_initial_schema.sql`, matcher-score strength added in `038`)
    /// derives a `factors` row from every claim→claim edge, keyed
    /// `properties->>'source_edge_id'`, and no trigger fires when the edge is
    /// retracted (or deleted). So closing the edge's `valid_to` alone leaves the
    /// factor — and its `bp_messages` — corroborating in the belief graph
    /// permanently. This follows the cull order of migration
    /// `012_cull_low_similarity_corroborates` (`bp_messages` → `factors` →
    /// edge, all keyed by `source_edge_id`), except that the edge is retracted
    /// rather than deleted.
    ///
    /// `mass_functions` keyed on the edge's slot (`slot_kind = 'edge'`) are
    /// deleted too (not retracted, so `unretract_bba` cannot revive them).
    /// The edge writers
    /// (`epigraph-api/src/routes/cross_source.rs::decide_candidate` and
    /// `epigraph-mcp/src/tools/matching.rs::decide_match_candidate`, both
    /// through `MatchCandidateRepo::promote_if_pending_conn`
    /// and `EdgeRepository::create_symmetric_if_absent_signed_conn`, and the
    /// matcher's auto-promote, `epigraph-engine/src/matching/policy.rs::write_edge`,
    /// through `EdgeRepository::create_symmetric_if_absent_conn`) never call
    /// `auto_wire_edge_if_epistemic`, so today that count is 0 — but
    /// `epigraph-engine/src/retraction_cascade.rs` documents why leaving one
    /// behind is unrecoverable: `auto_wire_edge_if_epistemic` short-circuits on
    /// `exists_for_edge`, so a stale BBA makes any future re-wire of a
    /// re-promoted pair a permanent no-op, and recompute cannot remove it
    /// because the combine path reads `mass_functions.masses` verbatim.
    /// Deleting zero rows is free; omitting the statement would make this
    /// method correct only by accident of the current promote path.
    ///
    /// # Scoping
    ///
    /// Edges are matched by **claim pair + the
    /// `properties->>'source' = 'cross_source_matcher'` marker**, not by
    /// `relationship` (a `contradicts` promotion is equally retirable) and not
    /// by `candidate_id` (reversed-duplicate candidates share a single edge
    /// stamped with only one of their ids). Same scoping the
    /// `retire_match_candidates` operator binary uses.
    ///
    /// # Status
    ///
    /// Writes `stale`, the fourth value of the
    /// `match_candidates_status_valid` CHECK (migration `036`), and the value
    /// the CLI already writes. `verifier_verdict` / `verifier_rationale` are
    /// deliberately left intact: they record what the *verifier* found, not
    /// what the operator decided, and overwriting the rationale alone would
    /// leave a row whose rationale contradicts the verdict beside it — the
    /// exact inconsistency [`Self::upsert`]'s paired guard exists to prevent.
    /// Attribution of the retirement lives in `decided_by` / `decided_at`.
    ///
    /// Tolerates any starting status (the CLI does the same): a candidate that
    /// is `pending`, `rejected` or already `stale` simply has no in-force
    /// matcher edge to retract, and the flip to `stale` is idempotent.
    ///
    /// # Migrations 117 and 118: an administrative act, on a privileged session
    ///
    /// Retirement is administrative end to end. Its cascade retracts a matcher
    /// edge that, between two public claims, nobody owns (117), and its act,
    /// the flip to `stale`, is refused on a non-privileged session by 118's
    /// `match_candidates_stale_guard` (MC01). So the flip and the cascade run
    /// together, in ONE transaction, on a privileged (maintenance) session:
    /// this method on a pool, [`Self::retire_conn`] on a connection. A request
    /// path with no maintenance connection records the retirement as a
    /// deferred request instead and leaves the candidate untouched
    /// (`epigraph_engine::admin_cascade`).
    pub async fn retire(&self, id: Uuid, by: Option<Uuid>) -> Result<RetirementOutcome, DbError> {
        let mut conn = self.pool.acquire().await?;
        Self::retire_conn(&mut conn, id, by, None).await
    }

    /// [`Self::retire`] on a connection the caller owns: the maintenance
    /// connection of a request path, or of the operator's replay.
    ///
    /// `expected_status`, when given, is the status the candidate had when the
    /// retirement was requested. The retirement goes ahead only if the
    /// candidate still has that status (or is already `stale`, when the flip is
    /// idempotent); otherwise the candidate was decided again in between, and
    /// retiring it would withdraw a decision the requester never saw. The
    /// refusal is loud and nothing is written.
    ///
    /// # Errors
    /// [`DbError::Refused`] (backlog 05f56dde): of kind
    /// [`RefusalKind::Authority`](crate::RefusalKind::Authority) on a
    /// non-privileged session, of kind
    /// [`RefusalKind::State`](crate::RefusalKind::State) when the candidate's
    /// status is no longer `expected_status` or the flip to `stale` did not
    /// change exactly one row. The query's error otherwise, converted by
    /// `From<sqlx::Error>` (a missing candidate is
    /// `QueryFailed { source: RowNotFound }`).
    pub async fn retire_conn(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        by: Option<Uuid>,
        expected_status: Option<&str>,
    ) -> Result<RetirementOutcome, DbError> {
        use sqlx::Acquire;
        let mut tx = conn.begin().await?;
        require_privileged(&mut tx, "MatchCandidateRepo::retire_conn").await?;
        let previous_status = mark_retired_on(&mut tx, id, by, expected_status).await?;
        let mut outcome = retract_candidate_edges(&mut tx, id).await?;
        tx.commit().await?;
        outcome.previous_status = previous_status;
        Ok(outcome)
    }

    pub async fn list_pending(&self, limit: i64) -> sqlx::Result<Vec<MatchCandidateRow>> {
        sqlx::query_as(
            "SELECT * FROM match_candidates
             WHERE status = 'pending'
             ORDER BY score DESC
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
    }

    /// Rows in any status, sorted by score desc, optionally filtered by status.
    ///
    /// # Tenancy (PR-09)
    ///
    /// `match_candidates` is **not** in migration 062's `tier_a` array, so it
    /// carries no `visibility` / `owner_group_id` of its own. Visibility is
    /// therefore derived from the pair it names: a row is returned only when the
    /// viewer can read **both** `claim_a` and `claim_b`. Deriving from one side
    /// would leak the other's id, and the row's `verifier_rationale` is free
    /// text written from both claims' content — it is the leakiest column in the
    /// table, not an identifier.
    ///
    /// Both joins are INNER, so a candidate naming a claim the viewer cannot see
    /// is absent rather than partially rendered (§8.5's existence-oracle rule).
    pub async fn list(
        &self,
        viewer: &crate::visibility::Viewer,
        status: Option<&str>,
        limit: i64,
    ) -> sqlx::Result<Vec<MatchCandidateRow>> {
        let mut conn = self.pool.acquire().await?;
        Self::list_conn(&mut conn, viewer, status, limit).await
    }

    /// [`Self::list`] on a caller-supplied connection: the form a request
    /// reaches through `ScopedPool::read_as`, so the session's row security
    /// agrees with the predicate. The pool form delegates here. The repo's own
    /// pool is unstamped: under FORCEd row security on the application role,
    /// the joins to `claims` admit public claims only, and every candidate
    /// naming one of the viewer's own group-private claims vanishes.
    ///
    /// # Errors
    /// As [`Self::list`].
    pub async fn list_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        status: Option<&str>,
        limit: i64,
    ) -> sqlx::Result<Vec<MatchCandidateRow>> {
        match status {
            Some(s) => {
                let sql = viewer.splice(
                    "SELECT mc.* FROM match_candidates mc
                     JOIN claims ca ON ca.id = mc.claim_a
                     JOIN claims cb ON cb.id = mc.claim_b
                     WHERE mc.status = $1 /* {VISIBILITY:ca} */ /* {VISIBILITY:cb} */
                     ORDER BY mc.score DESC
                     LIMIT $2",
                    3,
                );
                let mut q = sqlx::query_as(&sql).bind(s).bind(limit);
                if let Some(g) = viewer.group_bind() {
                    q = q.bind(g);
                }
                q.fetch_all(&mut *conn).await
            }
            None => {
                let sql = viewer.splice(
                    "SELECT mc.* FROM match_candidates mc
                     JOIN claims ca ON ca.id = mc.claim_a
                     JOIN claims cb ON cb.id = mc.claim_b
                     WHERE true /* {VISIBILITY:ca} */ /* {VISIBILITY:cb} */
                     ORDER BY mc.score DESC
                     LIMIT $1",
                    2,
                );
                let mut q = sqlx::query_as(&sql).bind(limit);
                if let Some(g) = viewer.group_bind() {
                    q = q.bind(g);
                }
                q.fetch_all(&mut *conn).await
            }
        }
    }

    /// All rows where `claim_id` is either side of the pair. Used by the
    /// per-claim "find cross-source matches" API/MCP read paths.
    ///
    /// Same both-sides-visible rule as [`Self::list`]; see its doc.
    pub async fn list_for_claim(
        &self,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> sqlx::Result<Vec<MatchCandidateRow>> {
        let mut conn = self.pool.acquire().await?;
        Self::list_for_claim_conn(&mut conn, viewer, claim_id).await
    }

    /// [`Self::list_for_claim`] on a caller-supplied connection: the form a request
    /// reaches through `ScopedPool::read_as`, so the session's row security
    /// agrees with the predicate. The pool form delegates here.
    ///
    /// # Errors
    /// As [`Self::list_for_claim`].
    pub async fn list_for_claim_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> sqlx::Result<Vec<MatchCandidateRow>> {
        let sql = viewer.splice(
            "SELECT mc.* FROM match_candidates mc
             JOIN claims ca ON ca.id = mc.claim_a
             JOIN claims cb ON cb.id = mc.claim_b
             WHERE (mc.claim_a = $1 OR mc.claim_b = $1)
               /* {VISIBILITY:ca} */ /* {VISIBILITY:cb} */
             ORDER BY mc.score DESC",
            2,
        );
        let mut q = sqlx::query_as(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }

    /// Cross-source **sweep coverage** for one claim: the value of
    /// `claims.last_match_scan_at` (migration `037`), which
    /// `epigraph-cli/src/bin/cross_source_sweep.rs` stamps over every seed it
    /// scans.
    ///
    /// # Why this lives here
    ///
    /// It reads `claims`, not `match_candidates`, but it is the third leg of
    /// the same per-claim read as [`Self::list_for_claim`] and
    /// [`Self::corroborates_edges_for_claim`] — the cross-source match view of
    /// a claim — and [`Self::corroborates_edges_for_claim`] already sets the
    /// precedent of querying another table from this repo. Putting it on
    /// `ClaimRepository` instead would mean widening the shared `ClaimRow`
    /// projection every `Claim`-returning statement decodes, for one column
    /// that no `Claim` carries.
    ///
    /// # Three-state return
    ///
    /// `Option<Option<_>>` on purpose; flattening loses the distinction the
    /// caller exists to make.
    ///
    /// - `Ok(None)` — **no row this viewer may read**. Either the claim does
    ///   not exist or it is not visible. The caller must report NOTHING about
    ///   sweep coverage in this case: saying "never swept" about a row the
    ///   viewer has no right to read is both a false statement (it may well
    ///   have been swept) and an assertion about the existence of that row.
    /// - `Ok(Some(None))` — visible, and `last_match_scan_at IS NULL`: the
    ///   matcher has never scanned this claim. An empty candidate list here
    ///   means "not looked at yet", not "looked at and found nothing".
    /// - `Ok(Some(Some(ts)))` — visible, last scanned at `ts`.
    ///
    /// # Tenancy
    ///
    /// Same `{VISIBILITY:…}` predicate every other claim read on this branch
    /// carries. A timestamp is a small datum, but "was this id scanned" is
    /// still an existence oracle over `claims`.
    pub async fn last_match_scan_at(
        &self,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> sqlx::Result<Option<Option<DateTime<Utc>>>> {
        let mut conn = self.pool.acquire().await?;
        Self::last_match_scan_at_conn(&mut conn, viewer, claim_id).await
    }

    /// [`Self::last_match_scan_at`] on a caller-supplied connection: the form a request
    /// reaches through `ScopedPool::read_as`, so the session's row security
    /// agrees with the predicate. The pool form delegates here.
    ///
    /// # Errors
    /// As [`Self::last_match_scan_at`].
    pub async fn last_match_scan_at_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> sqlx::Result<Option<Option<DateTime<Utc>>>> {
        let sql = viewer.splice(
            "SELECT c.last_match_scan_at FROM claims c
             WHERE c.id = $1 /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_optional(&mut *conn).await
    }

    /// Whether `claim_id` is a structural node (`properties.level` in
    /// [`STRUCTURAL_LEVELS`]: thesis, section or paragraph), which the
    /// cross-source matcher never seeds, never proposes and never promotes.
    ///
    /// `find_cross_source_matches` reads it so it does not report such a
    /// claim as `never_swept: true`: that answer tells the caller to wait for
    /// a sweep, and no sweep will ever cover a structural claim.
    ///
    /// Same visibility contract as [`Self::last_match_scan_at_conn`]:
    /// `Ok(None)` means no row this viewer may read, and the caller reports
    /// nothing about it.
    ///
    /// # Errors
    /// Any database error.
    pub async fn is_structural_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> sqlx::Result<Option<bool>> {
        let sql = viewer.splice(
            "SELECT COALESCE(btrim(c.properties->>'level') = ANY($2::text[]), false)
             FROM claims c
             WHERE c.id = $1 /* {VISIBILITY:c} */",
            3,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql)
            .bind(claim_id)
            .bind(&STRUCTURAL_LEVELS[..]);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_optional(&mut *conn).await
    }

    /// In-force `CORROBORATES` edges incident on `claim_id` — the already-promoted half
    /// of a cross-source match read.
    ///
    /// # Tenancy (PR-09)
    ///
    /// This SQL previously lived inline in **two** places —
    /// `epigraph-mcp/src/tools/matching.rs::find_cross_source_matches` and
    /// `epigraph-api/src/routes/cross_source.rs::get_cross_source_matches` —
    /// duplicated, unfiltered, and returning the id of the claim on the far end
    /// of every edge. It is one function now, which is what CLAUDE.md's
    /// "do not duplicate SQL between them" asks for, and it filters.
    ///
    /// The predicate is on `edges` (`Viewer::edge_predicate_fragment`, the
    /// co-ownership INTERSECTION, since PR-13 created the column it names)
    /// **and** on the far-side claim. The edge
    /// predicate alone is not enough: `edges.owner_group_id` today defaults to
    /// the world group for every pre-062 row, so a public edge would still hand
    /// back a private claim's id.
    pub async fn corroborates_edges_for_claim(
        &self,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> sqlx::Result<Vec<(Uuid, Uuid, Uuid, serde_json::Value)>> {
        let mut conn = self.pool.acquire().await?;
        Self::corroborates_edges_for_claim_conn(&mut conn, viewer, claim_id).await
    }

    /// [`Self::corroborates_edges_for_claim`] on a caller-supplied connection: the form a request
    /// reaches through `ScopedPool::read_as`, so the session's row security
    /// agrees with the predicate. The pool form delegates here.
    ///
    /// # Errors
    /// As [`Self::corroborates_edges_for_claim`].
    pub async fn corroborates_edges_for_claim_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> sqlx::Result<Vec<(Uuid, Uuid, Uuid, serde_json::Value)>> {
        let sql = viewer.splice(
            "SELECT e.id, e.source_id, e.target_id, e.properties
             FROM edges e
             JOIN claims far
               ON far.id = CASE WHEN e.source_id = $1 THEN e.target_id ELSE e.source_id END
             WHERE e.relationship IN ('CORROBORATES', 'corroborates')
               AND (e.source_id = $1 OR e.target_id = $1)
               AND (e.valid_to IS NULL OR e.valid_to > now())
               AND far.is_current
               /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:far} */",
            2,
        );
        let mut q = sqlx::query_as(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }
}

/// Take the verifier's rationale and the three notes in `features` off every link
/// with the matcher's `source` that says something about a claim of `sealed`, a
/// retracted one included. The ids, the scores, the verdict and `decided_by` stay.
/// How many links held any.
///
/// Such a link has the claim at an end, or names a candidate of the claim: a
/// supersession or a merge moves a link to another claim, and the candidate it was
/// written for still says which two claims its words are about. The end is asked
/// as well, since a link need not name a candidate that is still there.
///
/// Its attestation goes with the words (`signature`, `signer_id`, `content_hash`,
/// as migration 117's `edges_repoint_unsign` does): it was made over them.
///
/// The links are locked in id order, after the candidates, as a retirement takes
/// them. The matcher writes its link in the transaction that stored the words on
/// the candidate, under the claims' lock that migration 542's trigger took, and
/// copies them from that row. So a link is here to be cleared or has no words.
///
/// `@>` and not `->>`: `idx_edges_properties` (GIN) answers it. Migration 565 does
/// the same to the links of claims that were sealed before.
async fn clear_link_words_conn(
    conn: &mut sqlx::PgConnection,
    sealed: &[Uuid],
) -> sqlx::Result<u64> {
    let done = sqlx::query(
        "WITH held AS MATERIALIZED (
             SELECT e.id FROM edges e
             WHERE ((e.source_type = 'claim' AND e.source_id = ANY($1))
                    OR (e.target_type = 'claim' AND e.target_id = ANY($1))
                    OR e.properties @> ANY (ARRAY(
                           SELECT jsonb_build_object('candidate_id', m.id)
                             FROM match_candidates m
                            WHERE m.claim_a = ANY($1) OR m.claim_b = ANY($1))))
               AND e.properties ->> 'source' = 'cross_source_matcher'
               AND (e.properties ->> 'verifier_rationale' IS NOT NULL
                    OR (jsonb_typeof(e.properties -> 'features') = 'object'
                        AND e.properties -> 'features' ?| $2))
             ORDER BY e.id FOR UPDATE
         )
         UPDATE edges e
            SET properties = (e.properties - 'verifier_rationale')
                    || CASE WHEN jsonb_typeof(e.properties -> 'features') = 'object'
                            THEN jsonb_build_object('features',
                                    (e.properties -> 'features') - $2)
                            ELSE '{}'::jsonb END,
                signature = NULL, signer_id = NULL, content_hash = NULL
           FROM held WHERE e.id = held.id",
    )
    .bind(sealed)
    .bind([VERDICT_BASIS_KEY, DECLINED_BASIS_KEY, FAILED_BASIS_KEY].map(str::to_string))
    .execute(&mut *conn)
    .await?;
    Ok(done.rows_affected())
}

/// The candidate's committed status and verdict, and whether the verifier
/// declined the pair, read after a conditional
/// decide matched no row: for the refusal's message, and to tell a promote
/// that lost to a decision from one that lost to a verdict re-score.
async fn current_decision(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
) -> sqlx::Result<(String, Option<String>, bool, bool)> {
    sqlx::query_as(
        "SELECT status, verifier_verdict, features -> $2 IS NOT NULL,
                features -> $3 IS NOT NULL
         FROM match_candidates WHERE id = $1",
    )
    .bind(id)
    .bind(DECLINED_BASIS_KEY)
    .bind(FAILED_BASIS_KEY)
    .fetch_one(&mut *conn)
    .await
}

/// Refuse a non-privileged session (migration 114's
/// `epigraph_session_is_privileged_writer()`), naming the caller: a
/// [`DbError::Refused`] of kind `Authority`, never a `sqlx::Error::Protocol`,
/// which every transport redacts as a server fault (backlog 05f56dde).
async fn require_privileged(conn: &mut sqlx::PgConnection, what: &str) -> Result<(), DbError> {
    let privileged: bool =
        sqlx::query_scalar("SELECT public.epigraph_session_is_privileged_writer()")
            .fetch_one(&mut *conn)
            .await?;
    if privileged {
        return Ok(());
    }
    Err(DbError::Refused {
        kind: crate::RefusalKind::Authority,
        message: format!(
            "{what} runs only on a privileged (maintenance) connection: a promoted matcher edge \
             between two public claims is owned by nobody (migration 117), and the flip to \
             `stale` is an administrative act (migration 118)"
        ),
    })
}

/// The act of [`MatchCandidateRepo::retire_conn`]: row-lock the candidate,
/// check it still has `expected_status` (when given), flip it to `stale`, and
/// return its previous status.
///
/// The row lock serialises retirement against a concurrent decide and against
/// a concurrent retire of the same row. A decide's write is
/// [`MatchCandidateRepo::promote_if_pending_conn`] / `reject_if_pending`: a decide
/// that arrives after this lock waits for it, re-reads the row as `stale` and
/// is refused. A promote already in flight holds the row lock from its status
/// flip until its edge INSERT commits (one transaction), so this `FOR UPDATE`
/// waits for it, reads `promoted`, and the cascade below retracts the edge it
/// wrote. (Before `promote_if_pending_conn`, the flip and the INSERT were two
/// autocommit statements and a retirement could run between them, leaving the
/// row `stale` with a live matcher edge.)
///
/// The flip is checked (`rows_affected == 1`): on a privileged session nothing
/// filters the row, so a flip that changed nothing means the row vanished
/// under the lock, and the retirement must not report success.
///
/// Both refusals are [`DbError::Refused`] of kind `State` (backlog 05f56dde),
/// with literal text and the candidate's id and statuses only.
async fn mark_retired_on(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    by: Option<Uuid>,
    expected_status: Option<&str>,
) -> Result<String, DbError> {
    let previous_status: String =
        sqlx::query_scalar("SELECT status FROM match_candidates WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
    if let Some(expected) = expected_status {
        if previous_status != expected && previous_status != "stale" {
            return Err(DbError::Refused {
                kind: crate::RefusalKind::State,
                message: format!(
                    "match candidate {id} was {expected} when its retirement was requested and \
                     is {previous_status} now: it was decided again in between, so the request \
                     is not carried out; nothing was changed"
                ),
            });
        }
    }
    let flipped = sqlx::query(
        "UPDATE match_candidates
         SET status = 'stale', decided_at = now(), decided_by = $2
         WHERE id = $1",
    )
    .bind(id)
    .bind(by)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if flipped != 1 {
        return Err(DbError::Refused {
            kind: crate::RefusalKind::State,
            message: format!(
                "match candidate {id}: the flip to stale changed {flipped} rows, not 1; nothing \
                 was retired"
            ),
        });
    }
    Ok(previous_status)
}

/// The cascade of [`MatchCandidateRepo::retire`], unchecked: the callers
/// establish the privilege and own the transaction. `previous_status` is left
/// empty for the caller to fill.
///
/// Edges are matched by **claim pair + the `properties->>'source' =
/// 'cross_source_matcher'` marker**, not by `relationship` (a `contradicts`
/// promotion is equally retirable) and not by `candidate_id` (reversed-duplicate
/// candidates share a single edge stamped with only one of their ids).
async fn retract_candidate_edges(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
) -> sqlx::Result<RetirementOutcome> {
    let (claim_a, claim_b): (Uuid, Uuid) =
        sqlx::query_as("SELECT claim_a, claim_b FROM match_candidates WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;

    // Capture the full rows, not just their ids: this SELECT is the snapshot
    // (see `RetirementOutcome::retracted_edges`).
    let retracted_edges: Vec<RetiredEdge> = sqlx::query_as(
        "SELECT id AS edge_id, source_id, target_id, relationship, properties, created_at
         FROM edges
         WHERE ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))
           AND properties->>'source' = 'cross_source_matcher'",
    )
    .bind(claim_a)
    .bind(claim_b)
    .fetch_all(&mut *conn)
    .await?;

    let edge_ids: Vec<Uuid> = retracted_edges.iter().map(|e| e.edge_id).collect();

    // `factors.properties->>'source_edge_id'` is text (the trigger builds it
    // with `jsonb_build_object('source_edge_id', NEW.id)`), so compare against
    // the text form of the ids.
    let edge_id_texts: Vec<String> = edge_ids.iter().map(Uuid::to_string).collect();

    let bp_messages_deleted = sqlx::query(
        "DELETE FROM bp_messages WHERE factor_id IN
         (SELECT id FROM factors WHERE properties->>'source_edge_id' = ANY($1))",
    )
    .bind(&edge_id_texts)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    let factors_deleted =
        sqlx::query("DELETE FROM factors WHERE properties->>'source_edge_id' = ANY($1)")
            .bind(&edge_id_texts)
            .execute(&mut *conn)
            .await?
            .rows_affected();

    // RETRACT, do not DELETE. The edge is a primary epistemic record -- the
    // assertion "the matcher claimed these two claims match, and someone
    // promoted it" -- carrying `properties.decided_by`, the signature and the
    // content hash. Closing `valid_to` removes the edge from every reader that
    // honours `EDGE_IN_FORCE` while keeping the row queryable and the
    // retirement reversible. The derived rows -- bp_messages and factors above,
    // mass_functions below -- are materializations, so removing them is cache
    // invalidation and they regenerate from live edges.
    //
    // `AND valid_to IS NULL` makes this idempotent: retiring twice does not
    // advance an existing retraction's timestamp.
    let edges_retracted =
        sqlx::query("UPDATE edges SET valid_to = now() WHERE id = ANY($1) AND valid_to IS NULL")
            .bind(&edge_ids)
            .execute(&mut *conn)
            .await?
            .rows_affected();

    // The edge-keyed BBAs, routinely somebody else's rows (the writer who
    // wired the edge, or the target claim's group). This runs on a privileged
    // session, so `delete_edge_bbas` is the plain statement (migration 117).
    let bbas_invalidated = crate::repos::mass_function::delete_edge_bbas(
        &mut *conn,
        &edge_ids,
        crate::repos::mass_function::EdgeBbaCascade::MatchCandidateRetire,
    )
    .await?;

    Ok(RetirementOutcome {
        previous_status: String::new(),
        affected_claims: vec![claim_a, claim_b],
        edges_retracted,
        factors_deleted,
        bp_messages_deleted,
        bbas_invalidated,
        retracted_edges,
    })
}
