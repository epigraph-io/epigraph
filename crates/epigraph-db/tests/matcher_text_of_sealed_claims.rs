//! The cross-source matcher's words about a claim go when the claim is sealed,
//! and none are stored on it afterwards (migration 542).
//!
//! A candidate row holds the verifier's `verifier_rationale`, written from both
//! claims' text, and three notes in `features` that carry a digest of it. The
//! seal clears the text and the digests on every candidate with a sealed end; a
//! trigger keeps a later or concurrent write from putting them back. The verdict,
//! score, status and scorer features stay, and so does the fact that the verifier
//! declined or failed on the pair, which a promotion asks for.
//!
//! [`every_file_that_handles_the_matchers_words_is_listed`] keeps the list of
//! places that store, return, print or send those words complete.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use epigraph_db::repos::match_blocker::MatchBlockerRepository;
use epigraph_db::repos::match_candidate::{
    DecideOutcome, MatchCandidateRepo, DECLINED_BASIS_KEY, FAILED_BASIS_KEY, VERDICT_BASIS_KEY,
};
use epigraph_db::repos::privatization::PrivatizationRepository;
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const WORDS: &str = "both say the heron nests in March";

fn pair(a: Uuid, b: Uuid) -> (Uuid, Uuid) {
    if a < b {
        (a, b)
    } else {
        (b, a)
    }
}

/// The scorer's features with all three notes.
fn noted() -> Value {
    json!({
        "cos": 0.5,
        VERDICT_BASIS_KEY: {"digest": "d"},
        DECLINED_BASIS_KEY: "d",
        FAILED_BASIS_KEY: {"digest": "d", "runs": 1, "at": "2026-01-01T00:00:00Z"},
    })
}

/// What the matcher writes about a pair it has a verdict on.
async fn store(conn: &mut PgConnection, a: Uuid, b: Uuid) -> Uuid {
    let (lo, hi) = pair(a, b);
    MatchCandidateRepo::upsert_conn(
        conn,
        lo,
        hi,
        0.8,
        noted(),
        "pending",
        None,
        Some("paraphrase"),
        Some(WORDS),
    )
    .await
    .expect("upsert")
    .id
}

type Row = (Option<String>, Value, Option<String>, String, f32);

async fn row(pool: &PgPool, id: Uuid) -> Row {
    sqlx::query_as(
        "SELECT verifier_rationale, features, verifier_verdict, status, score \
           FROM match_candidates WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("candidate")
}

fn kept() -> Row {
    let words = Some(WORDS.to_string());
    (
        words,
        noted(),
        Some("paraphrase".into()),
        "pending".into(),
        0.8,
    )
}

fn cleared() -> Row {
    let verdict = Some("paraphrase".to_string());
    let features = json!({
        "cos": 0.5,
        DECLINED_BASIS_KEY: "",
        FAILED_BASIS_KEY: {"digest": "", "runs": 1, "at": "2026-01-01T00:00:00Z"},
    });
    (None, features, verdict, "pending".into(), 0.8)
}

/// Each piece made from the text, alone on its row.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Piece {
    Rationale,
    Verdict,
    Declined,
    Failed,
}

const PIECES: [Piece; 4] = [
    Piece::Rationale,
    Piece::Verdict,
    Piece::Declined,
    Piece::Failed,
];

impl Piece {
    fn features(self) -> Value {
        match self {
            Self::Rationale => json!({"cos": 0.5}),
            Self::Verdict => json!({"cos": 0.5, VERDICT_BASIS_KEY: {"digest": "d"}}),
            Self::Declined => json!({"cos": 0.5, DECLINED_BASIS_KEY: "d"}),
            Self::Failed => json!({"cos": 0.5, FAILED_BASIS_KEY:
                {"digest": "d", "runs": 3, "at": "2026-01-01T00:00:00Z"}}),
        }
    }

    fn words(self) -> Option<String> {
        (self == Self::Rationale).then(|| WORDS.to_string())
    }

    fn cleared(self) -> (Option<String>, Value) {
        let features = match self {
            Self::Rationale | Self::Verdict => json!({"cos": 0.5}),
            Self::Declined => json!({"cos": 0.5, DECLINED_BASIS_KEY: ""}),
            Self::Failed => json!({"cos": 0.5, FAILED_BASIS_KEY:
                {"digest": "", "runs": 3, "at": "2026-01-01T00:00:00Z"}}),
        };
        (None, features)
    }

    /// What a promotion of the pair answers when a note forbids it.
    fn refusal(self) -> Option<DecideOutcome> {
        match self {
            Self::Rationale | Self::Verdict => None,
            Self::Declined => Some(DecideOutcome::VerifierDeclined),
            Self::Failed => Some(DecideOutcome::VerifierFailed),
        }
    }
}

/// A pair for each piece, all with the claim `shared`.
async fn pieces(pool: &PgPool, w: &World, shared: Uuid) -> Vec<(Piece, Uuid)> {
    let mut out = Vec::new();
    for piece in PIECES {
        let (a, b) = pair(
            shared,
            w.claim(pool, &format!("other end of {piece:?}")).await,
        );
        let id = sqlx::query_scalar(
            "INSERT INTO match_candidates (claim_a, claim_b, score, features, status, \
                                           verifier_rationale) \
             VALUES ($1, $2, 0.8, $3, 'pending', $4) RETURNING id",
        )
        .bind(a)
        .bind(b)
        .bind(piece.features())
        .bind(piece.words())
        .fetch_one(pool)
        .await
        .expect("a candidate with one piece");
        out.push((piece, id));
    }
    out
}

/// No text is left on the rows, and a promotion the note refused is refused.
async fn assert_cleared_and_refused(pool: &PgPool, rows: &[(Piece, Uuid)], what: &str) {
    let mut conn = pool.acquire().await.expect("acquire");
    for (piece, id) in rows {
        let (words, features, ..) = row(pool, *id).await;
        assert_eq!((words, features), piece.cleared(), "{what}: {piece:?}");
        if let Some(refusal) = piece.refusal() {
            let got = promote(&mut conn, *id).await;
            assert_eq!(got, refusal, "{what}: {piece:?}");
        }
    }
}

async fn promote(conn: &mut PgConnection, id: Uuid) -> DecideOutcome {
    MatchCandidateRepo::promote_if_pending_conn(
        conn,
        None,
        id,
        None,
        None,
        "CORROBORATES",
        json!({"source": "cross_source_matcher"}),
    )
    .await
    .expect("promote")
}

struct World {
    agent: Uuid,
    group: Uuid,
}

impl World {
    async fn new(pool: &PgPool) -> Self {
        let (agent, group) = fixture::seed_agent_with_group(pool, "542").await;
        Self { agent, group }
    }

    async fn claim(&self, pool: &PgPool, text: &str) -> Uuid {
        fixture::seed_group_claim(pool, self.agent, self.group, text).await
    }

    /// Three claims in id order, so the middle one is `claim_b` of one pair and
    /// `claim_a` of the other.
    async fn three(&self, pool: &PgPool) -> [Uuid; 3] {
        let mut ids = [Uuid::nil(); 3];
        for (i, id) in ids.iter_mut().enumerate() {
            *id = self.claim(pool, &format!("claim {i}")).await;
        }
        ids.sort();
        ids
    }

    /// Take the seal route's lock, then seal.
    async fn seal(&self, conn: &mut PgConnection, claim: Uuid) {
        PrivatizationRepository::lock_claims_for_seal_conn(conn, &[claim])
            .await
            .expect("the seal's lock");
        fixture::seal_bare_claim(conn, self.group, claim).await;
    }
}

async fn without_the_trigger(conn: &mut PgConnection) {
    sqlx::query("ALTER TABLE match_candidates DISABLE TRIGGER match_candidate_sealed_words")
        .execute(conn)
        .await
        .expect("disable the trigger");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_clears_the_matchers_words_about_the_claim(pool: PgPool) {
    let w = World::new(&pool).await;
    let [low, middle, high] = w.three(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let as_b = store(&mut conn, low, middle).await;
    let as_a = store(&mut conn, middle, high).await;
    let elsewhere = store(&mut conn, low, high).await;
    for id in [as_b, as_a, elsewhere] {
        assert_eq!(row(&pool, id).await, kept(), "CONTROL: stored");
    }
    let alone = pieces(&pool, &w, middle).await;
    // The seal clears the words itself, not through 542's trigger.
    without_the_trigger(&mut conn).await;

    w.seal(&mut conn, middle).await;
    assert_eq!(row(&pool, as_b).await, cleared(), "sealed as claim_b");
    assert_eq!(row(&pool, as_a).await, cleared(), "sealed as claim_a");
    assert_eq!(row(&pool, elsewhere).await, kept(), "neither end is sealed");
    assert_cleared_and_refused(&pool, &alone, "sealed").await;

    let again = MatchCandidateRepo::clear_words_of_sealed_conn(&mut conn, &[middle])
        .await
        .expect("clear again");
    assert_eq!(again, 0, "a second run finds nothing to clear");
}

/// Two seals that share candidates lock them in one order, whatever the order
/// they lie in on disk.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_locks_the_candidates_in_id_order(pool: PgPool) {
    let w = World::new(&pool).await;
    let [low, middle, high] = w.three(&pool).await;
    // The larger id is stored first.
    let [small, large] = [1u128, 2].map(Uuid::from_u128);
    for (id, a, b) in [(large, low, middle), (small, middle, high)] {
        sqlx::query(
            "INSERT INTO match_candidates (id, claim_a, claim_b, score, features, status, \
                                           verifier_rationale) \
             VALUES ($1, $2, $3, 0.8, '{}', 'pending', $4)",
        )
        .bind(id)
        .bind(a)
        .bind(b)
        .bind(WORDS)
        .execute(&pool)
        .await
        .expect("a candidate");
    }
    let lock = "SELECT 1 FROM match_candidates WHERE id = $1 FOR UPDATE NOWAIT";
    let mut other = pool.begin().await.expect("begin");
    sqlx::query(lock)
        .bind(small)
        .execute(&mut *other)
        .await
        .expect("another writer holds the smaller id");

    let mut seal = pool.acquire().await.expect("acquire");
    {
        let mut sealing = std::pin::pin!(w.seal(&mut seal, middle));
        let early = tokio::time::timeout(Duration::from_millis(700), &mut sealing).await;
        assert!(early.is_err(), "the seal waits for the smaller id");
        sqlx::query(lock)
            .bind(large)
            .execute(&mut *other)
            .await
            .expect("and holds no larger one yet");
        other.commit().await.expect("commit");
        sealing.await;
    }
    for id in [small, large] {
        assert_eq!(row(&pool, id).await.0, None);
    }
}

/// As the application role, which cannot see the ciphertext row of a group it is
/// not in.
#[sqlx::test(migrations = "../../migrations")]
async fn no_words_are_stored_about_a_sealed_claim(pool: PgPool) {
    let w = World::new(&pool).await;
    let [low, middle, high] = w.three(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    w.seal(&mut conn, middle).await;
    drop(conn);

    let ids = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let mut ids = Vec::new();
        for (a, b) in [(low, middle), (middle, high), (low, high)] {
            ids.push(store(&mut conn, a, b).await);
        }
        // The same pair again: the UPDATE arm.
        store(&mut conn, low, middle).await;
        (conn, ids)
    })
    .await;
    assert_eq!(row(&pool, ids[0]).await, cleared(), "sealed as claim_b");
    assert_eq!(row(&pool, ids[1]).await, cleared(), "sealed as claim_a");
    assert_eq!(row(&pool, ids[2]).await, kept(), "neither end is sealed");

    // Each piece on its own: a new row, and a change of a row without words.
    let alone = pieces(&pool, &w, middle).await;
    assert_cleared_and_refused(&pool, &alone, "a new row").await;
    for (piece, id) in &alone {
        sqlx::query(
            "UPDATE match_candidates SET features = $2, verifier_rationale = $3 WHERE id = $1",
        )
        .bind(id)
        .bind(piece.features())
        .bind(piece.words())
        .execute(&pool)
        .await
        .expect("write one piece");
    }
    assert_cleared_and_refused(&pool, &alone, "a changed row").await;

    // A row whose claim is replaced by the sealed one, at either end.
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query("DELETE FROM match_candidates")
        .execute(&pool)
        .await
        .expect("empty the table");
    for column in ["claim_a", "claim_b"] {
        let id = store(&mut conn, low, high).await;
        sqlx::query(&format!(
            "UPDATE match_candidates SET {column} = $2 WHERE id = $1"
        ))
        .bind(id)
        .bind(middle)
        .execute(&pool)
        .await
        .expect("replace a claim");
        assert_eq!(row(&pool, id).await, cleared(), "{column}");
    }
}

/// The two notes a run writes without a verdict, about a claim sealed after the
/// run chose the pair: both are stored without the digest, neither is an error.
#[sqlx::test(migrations = "../../migrations")]
async fn a_note_about_a_sealed_pair_is_stored_without_its_digest(pool: PgPool) {
    let w = World::new(&pool).await;
    let [low, middle, high] = w.three(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    w.seal(&mut conn, middle).await;
    let repo = MatchCandidateRepo::new(pool.clone());
    let run = Uuid::new_v4();
    let features = || json!({"cos": 0.5});

    let declined = (low, middle);
    let failed = (middle, high);
    // Twice: the INSERT, then the row it left.
    for _ in 0..2 {
        repo.note_declined(declined, 0.8, features(), run, "digest")
            .await
            .expect("note_declined");
        let runs = repo
            .note_failed(failed, 0.8, features(), run, "digest")
            .await
            .expect("note_failed");
        assert_eq!(runs, Some(1));
    }
    for ((a, b), refusal) in [
        (declined, DecideOutcome::VerifierDeclined),
        (failed, DecideOutcome::VerifierFailed),
    ] {
        let id: Uuid = sqlx::query_scalar(
            "SELECT id FROM match_candidates WHERE claim_a = $1 AND claim_b = $2",
        )
        .bind(a)
        .bind(b)
        .fetch_one(&pool)
        .await
        .expect("the candidate");
        assert!(!row(&pool, id)
            .await
            .1
            .to_string()
            .contains("\"digest\":\"d"));
        assert_eq!(promote(&mut conn, id).await, refusal);
    }
    // The readers of the notes answer.
    assert_eq!(
        repo.declined(&[declined]).await.expect("declined")[&declined],
        ""
    );
    assert_eq!(
        repo.failed(&[failed]).await.expect("failed")[&failed].digest,
        ""
    );
}

/// The verifier answers while the claim is being sealed: its words arrive after
/// the seal, or before it, and are gone either way.
#[sqlx::test(migrations = "../../migrations")]
async fn a_verdict_that_meets_a_seal_leaves_no_words(pool: PgPool) {
    let w = World::new(&pool).await;
    let [low, middle, high] = w.three(&pool).await;

    // The seal is first; the verdict waits for it.
    let mut seal = pool.begin().await.expect("begin");
    w.seal(&mut seal, middle).await;
    let mut verdict = pool.acquire().await.expect("acquire");
    let id = {
        let mut write = std::pin::pin!(store(&mut verdict, low, middle));
        let early = tokio::time::timeout(Duration::from_millis(500), &mut write).await;
        assert!(early.is_err(), "the verdict waits for the seal");
        seal.commit().await.expect("the seal commits");
        write.await
    };
    assert_eq!(row(&pool, id).await, cleared(), "the seal was first");

    // The verdict is first; the seal waits for it.
    let mut verdict = pool.begin().await.expect("begin");
    let id = store(&mut verdict, low, high).await;
    let mut seal = pool.acquire().await.expect("acquire");
    {
        let mut sealing = std::pin::pin!(w.seal(&mut seal, high));
        let early = tokio::time::timeout(Duration::from_millis(500), &mut sealing).await;
        assert!(early.is_err(), "the seal waits for the verdict");
        verdict.commit().await.expect("the verdict commits");
        sealing.await;
    }
    assert_eq!(row(&pool, id).await, cleared(), "the verdict was first");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_is_not_eligible_to_match(pool: PgPool) {
    let w = World::new(&pool).await;
    let [low, middle, high] = w.three(&pool).await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let mut eligible = Vec::new();
    for sealed in [false, true] {
        if sealed {
            w.seal(&mut conn, middle).await;
        }
        let got =
            MatchBlockerRepository::eligible_ids(&mut conn, &viewer, &[low, middle, high], &[])
                .await
                .expect("eligible_ids");
        eligible.push(got.into_iter().collect::<BTreeSet<Uuid>>());
    }
    assert_eq!(eligible[0], BTreeSet::from([low, middle, high]), "CONTROL");
    assert_eq!(eligible[1], BTreeSet::from([low, high]));
}

// ─── the migration ───────────────────────────────────────────────────────

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

async fn migrate_to(pool: &PgPool, max: i64) {
    let migrator = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    // 001's pg_dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// Every `public` function and trigger, with its definition, owner and grants.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'fn ' || p.oid::regprocedure::text || ' ' || md5(pg_get_functiondef(p.oid)) || \
                ' ' || p.proowner::regrole::text || ' ' || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f' \
         UNION ALL \
         SELECT 'trg ' || pg_get_triggerdef(t.oid) FROM pg_trigger t WHERE NOT t.tgisinternal",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

#[sqlx::test(migrations = false)]
async fn the_542_migration_clears_stored_words_and_its_undo_restores_the_catalog(pool: PgPool) {
    let migration = repo_file("migrations/542_matcher_words_of_sealed_claims.sql");
    let undo = repo_file("docs/runbooks/542-undo.sql");
    migrate_to(&pool, 541).await;
    // This build's seal calls 545's function (after 544's); neither knows 542.
    for later in [
        "migrations/544_link_ends_are_locked.sql",
        "migrations/545_acts_wait_for_link_writers.sql",
    ] {
        sqlx::raw_sql(&repo_file(later))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{later}: {e}"));
    }
    let below = catalog(&pool).await;

    // Candidates of a claim that was sealed before the migration.
    let w = World::new(&pool).await;
    let [low, middle, high] = w.three(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    w.seal(&mut conn, middle).await;
    let as_b = store(&mut conn, low, middle).await;
    let as_a = store(&mut conn, middle, high).await;
    let elsewhere = store(&mut conn, low, high).await;
    drop(conn);
    let alone = pieces(&pool, &w, middle).await;
    assert_eq!(
        row(&pool, as_b).await,
        kept(),
        "CONTROL: nothing guards 541"
    );

    migrate_to(&pool, 542).await;
    assert_eq!(row(&pool, as_b).await, cleared(), "sealed as claim_b");
    assert_eq!(row(&pool, as_a).await, cleared(), "sealed as claim_a");
    assert_eq!(row(&pool, elsewhere).await, kept(), "neither end is sealed");
    assert_cleared_and_refused(&pool, &alone, "542").await;
    let update = migration
        .rfind("UPDATE public.match_candidates m")
        .expect("542's UPDATE");
    let again = sqlx::raw_sql(&migration[update..])
        .execute(&pool)
        .await
        .expect("the UPDATE again");
    assert_eq!(again.rows_affected(), 0, "a second run changes no row");

    let at = catalog(&pool).await;
    assert_eq!(
        at.difference(&below).count(),
        2,
        "one function, one trigger"
    );
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(catalog(&pool).await, below, "after the {run} run");
    }
    assert_eq!(
        row(&pool, as_b).await,
        cleared(),
        "the undo restores no words"
    );
    sqlx::raw_sql(&migration)
        .execute(&pool)
        .await
        .expect("542 applies again");
    assert_eq!(catalog(&pool).await, at, "the redo is 542");

    // A body the undo was not written against.
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_match_candidate_sealed_words() \
         RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
         AS $$ BEGIN RETURN NEW; END $$",
    )
    .execute(&pool)
    .await
    .expect("re-state the body");
    let restated = catalog(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let e = sqlx::raw_sql(&undo)
        .execute(&mut *conn)
        .await
        .expect_err("a body it does not know is refused");
    let code = e.as_database_error().and_then(|d| d.code());
    assert_eq!(code.as_deref(), Some("55000"), "{e}");
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    assert_eq!(catalog(&pool).await, restated);
}

// ─── the list of places ──────────────────────────────────────────────────

/// Every file that handles a `rationale`, or a whole candidate row, and what it
/// does with it. A new file fails the test below: say here what happens to the
/// words when one of the two claims is sealed.
const HANDLERS: &[(&str, &str)] = &[
    // The verifier's words about a pair of claims.
    (
        "crates/epigraph-api/src/routes/cross_source.rs",
        "returns the candidate's column",
    ),
    (
        "crates/epigraph-mcp/src/tools/matching.rs",
        "returns the candidate's column",
    ),
    (
        "crates/epigraph-db/src/repos/match_candidate.rs",
        "stores, reads and clears the column",
    ),
    (
        "crates/epigraph-engine/src/matching/policy.rs",
        "stores the column; writes the stored value on the edge",
    ),
    (
        "crates/epigraph-engine/src/matching/pipeline.rs",
        "reuses a stored verdict's words for the edge",
    ),
    (
        "crates/epigraph-engine/src/matching/verifier.rs",
        "the type of an answer",
    ),
    (
        "crates/epigraph-cli/src/matching_client.rs",
        "carries an answer from the model to the policy",
    ),
    (
        "crates/epigraph-cli/src/rerank/candidates.rs",
        "the type of an answer",
    ),
    (
        "crates/epigraph-cli/src/rerank/core.rs",
        "prints a preview; writes an edge while both claims are in scope",
    ),
    (
        "crates/epigraph-cli/src/rerank/prompt.rs",
        "asks the model for it",
    ),
    (
        "crates/epigraph-cli/src/bin/embed_bridge.rs",
        "prints a preview; writes it on an edge",
    ),
    (
        "crates/epigraph-cli/src/bin/retire_match_candidates.rs",
        "writes whole rows to the operator's undo file",
    ),
    ("crates/epigraph-db/src/lib.rs", "re-exports the row's type"),
    (
        "crates/epigraph-db/src/repos/mod.rs",
        "re-exports the row's type",
    ),
    // Whole rows of other tables, in a file that also names this one.
    (
        "crates/epigraph-db/src/repos/workflow.rs",
        "whole rows of workflow searches",
    ),
    // A person's or another program's reason, not the matcher's.
    (
        "services/explorer/src/pages/rulings.rs",
        "a docket recommendation",
    ),
    (
        "services/explorer/src/upstream/rulings.rs",
        "a docket recommendation",
    ),
    (
        "crates/epigraph-api/src/routes/edges.rs",
        "an example edge in a test",
    ),
    (
        "crates/epigraph-api/src/routes/workflows.rs",
        "a workflow step's reason",
    ),
    (
        "crates/epigraph-cli/src/bin/import_rulings_docket.rs",
        "a docket recommendation",
    ),
    (
        "crates/epigraph-cli/src/bin/ingest_git.rs",
        "a reason for a link between commits",
    ),
    (
        "crates/epigraph-cli/src/bin/ingest_git/tests.rs",
        "a reason for a link between commits",
    ),
    (
        "crates/epigraph-cli/src/operator/repeated_edges.rs",
        "example edges in a test",
    ),
    (
        "crates/epigraph-cli/src/enrichment/prompts.rs",
        "a reason for a link between commits",
    ),
    (
        "crates/epigraph-ingest/src/common/paths.rs",
        "a relationship's reason in an extraction",
    ),
    (
        "crates/epigraph-ingest/src/common/schema.rs",
        "a relationship's reason in an extraction",
    ),
    (
        "crates/epigraph-ingest/src/document/builder.rs",
        "a relationship's reason in an extraction",
    ),
    (
        "crates/epigraph-ingest/src/lib.rs",
        "a relationship's reason in an extraction",
    ),
    (
        "crates/epigraph-ingest/src/workflow/builder.rs",
        "a relationship's reason in an extraction",
    ),
    (
        "crates/epigraph-ingest/src/workflow/schema.rs",
        "a relationship's reason in an extraction",
    ),
    ("crates/epigraph-mcp/src/server.rs", "tool descriptions"),
    (
        "crates/epigraph-mcp/src/tools/evolve_step.rs",
        "the author's reason for a new step",
    ),
    (
        "crates/epigraph-mcp/src/tools/link_alternative.rs",
        "the author's reason for a link",
    ),
    (
        "crates/epigraph-mcp/src/tools/workflow_hierarchical.rs",
        "an empty field of a workflow step",
    ),
    (
        "crates/epigraph-mcp/src/tools/workflow_ingest.rs",
        "a workflow step's reason in a test",
    ),
    (
        "crates/epigraph-mcp/src/tools/workflows.rs",
        "an empty field of a workflow step",
    ),
    (
        "crates/epigraph-mcp/src/types.rs",
        "tool descriptions and the two reasons above",
    ),
    (
        "crates/epigraph-service/src/llm.rs",
        "an example answer in a test",
    ),
    (
        "crates/epigraph-service/src/rulings_docket/read.rs",
        "a docket recommendation",
    ),
    (
        "crates/epigraph-service/src/rulings_docket/record.rs",
        "a docket recommendation",
    ),
];

/// Whether the code (comments dropped) names the words, the notes made from the
/// text or the type of a whole row, or reads whole rows and names the table.
fn handles(source: &str) -> bool {
    let code: String = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//") && !l.trim_start().starts_with('#'))
        .flat_map(|l| [l, "\n"])
        .collect();
    let any = |names: &[&str]| names.iter().any(|n| code.contains(n));
    any(&[
        "rationale",
        "MatchCandidateRow",
        "_BASIS_KEY",
        VERDICT_BASIS_KEY,
        DECLINED_BASIS_KEY,
        FAILED_BASIS_KEY,
    ]) || (code.contains("match_candidates")
        && any(&["to_jsonb(", "row_to_json(", "* FROM", ".*", "RETURNING *"]))
}

#[test]
fn the_scan_sees_whole_rows_and_notes() {
    for (what, source) in [
        ("the row type", "fn f(rows: Vec<MatchCandidateRow>) {}"),
        (
            "a note",
            "\"SELECT m.features -> 'verdict_basis'\n FROM match_candidates m\"",
        ),
        ("a note by its constant", "features.get(FAILED_BASIS_KEY)"),
        (
            "a whole row",
            "\"SELECT to_jsonb(m)\n FROM match_candidates m\"",
        ),
        ("the column", "row.verifier_rationale"),
    ] {
        assert!(handles(source), "{what}");
    }
    for (what, source) in [
        ("a comment", "// verifier_rationale"),
        (
            "other columns",
            "\"SELECT id, status FROM match_candidates\"",
        ),
    ] {
        assert!(!handles(source), "{what}");
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            walk(&path, out);
        } else if path
            .extension()
            .is_some_and(|e| e == "rs" || e == "py" || e == "sql")
        {
            out.push(path);
        }
    }
}

#[test]
fn every_file_that_handles_the_matchers_words_is_listed() {
    let root = root().canonicalize().expect("the workspace");
    let mut files = Vec::new();
    walk(&root.join("scripts"), &mut files);
    walk(&root.join("experiments"), &mut files);
    for top in ["crates", "services"] {
        for part in std::fs::read_dir(root.join(top)).expect(top) {
            walk(&part.expect("a crate").path().join("src"), &mut files);
        }
    }
    assert!(files.len() > 200, "CONTROL: {} files read", files.len());
    let found: BTreeSet<String> = files
        .iter()
        .filter(|p| handles(&std::fs::read_to_string(p).unwrap_or_default()))
        .map(|p| {
            let rel = p.strip_prefix(&root).expect("under the workspace");
            rel.to_string_lossy().replace('\\', "/")
        })
        .collect();
    let listed: BTreeMap<&str, &str> = HANDLERS.iter().copied().collect();
    assert_eq!(listed.len(), HANDLERS.len(), "a file is listed twice");
    let listed: BTreeSet<String> = listed.keys().map(ToString::to_string).collect();
    let missing: Vec<_> = found.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&found).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "not listed in HANDLERS: {missing:?}; listed but handling none: {stale:?}"
    );
}
