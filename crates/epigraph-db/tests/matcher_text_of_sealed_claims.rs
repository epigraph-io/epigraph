//! The cross-source matcher's words about a claim go when the claim is sealed,
//! and none are stored on it afterwards (migration 542).
//!
//! A candidate row holds the verifier's `verifier_rationale`, written from both
//! claims' text, and three notes in `features` that carry a digest of it. The
//! seal clears them on every candidate with a sealed end; a trigger keeps a
//! later or concurrent write from putting them back. The verdict, score, status
//! and scorer features stay.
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
    MatchCandidateRepo, DECLINED_BASIS_KEY, FAILED_BASIS_KEY, VERDICT_BASIS_KEY,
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
    (None, json!({"cos": 0.5}), verdict, "pending".into(), 0.8)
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
    // The seal clears the words itself, not through 542's trigger.
    sqlx::query("ALTER TABLE match_candidates DISABLE TRIGGER match_candidate_sealed_words")
        .execute(&mut *conn)
        .await
        .expect("disable the trigger");

    w.seal(&mut conn, middle).await;
    assert_eq!(row(&pool, as_b).await, cleared(), "sealed as claim_b");
    assert_eq!(row(&pool, as_a).await, cleared(), "sealed as claim_a");
    assert_eq!(row(&pool, elsewhere).await, kept(), "neither end is sealed");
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

    // Each piece of text on its own, so the trigger looks for every one.
    for (what, features, words) in [
        ("rationale", json!({"cos": 0.5}), Some(WORDS)),
        ("verdict", json!({"cos": 0.5, VERDICT_BASIS_KEY: 1}), None),
        ("declined", json!({"cos": 0.5, DECLINED_BASIS_KEY: 1}), None),
        ("failed", json!({"cos": 0.5, FAILED_BASIS_KEY: 1}), None),
    ] {
        sqlx::query(
            "UPDATE match_candidates SET features = $2, verifier_rationale = $3 WHERE id = $1",
        )
        .bind(ids[0])
        .bind(features)
        .bind(words)
        .execute(&pool)
        .await
        .expect("write one piece");
        assert_eq!(row(&pool, ids[0]).await, cleared(), "{what}");
    }

    // The two notes a run writes without a verdict.
    let repo = MatchCandidateRepo::new(pool.clone());
    repo.note_declined((low, middle), 0.8, json!({}), Uuid::new_v4(), "digest")
        .await
        .expect("note_declined");
    assert_eq!(row(&pool, ids[0]).await, cleared(), "note_declined");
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
    assert_eq!(
        row(&pool, as_b).await,
        kept(),
        "CONTROL: nothing guards 541"
    );

    migrate_to(&pool, 542).await;
    assert_eq!(row(&pool, as_b).await, cleared(), "sealed as claim_b");
    assert_eq!(row(&pool, as_a).await, cleared(), "sealed as claim_a");
    assert_eq!(row(&pool, elsewhere).await, kept(), "neither end is sealed");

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
    // A person's or another program's reason, not the matcher's.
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

/// Code lines (comments dropped) that name the words or take a whole row.
fn handles(source: &str) -> bool {
    source.lines().map(str::trim_start).any(|l| {
        !l.starts_with("//")
            && !l.starts_with('#')
            && (l.contains("rationale")
                || l.contains("* FROM match_candidates")
                || (l.contains("to_jsonb(") && l.contains("match_candidates")))
    })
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
    for krate in std::fs::read_dir(root.join("crates")).expect("crates") {
        walk(&krate.expect("a crate").path().join("src"), &mut files);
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
