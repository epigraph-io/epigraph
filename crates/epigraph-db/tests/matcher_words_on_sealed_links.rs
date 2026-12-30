//! A seal takes the cross-source matcher's words off the links of the claims it
//! seals.
//!
//! A link the matcher wrote copies the verifier's `verifier_rationale`, made from
//! both claims' text, into its properties, and older ones carry in `features` the
//! three notes that hold a digest of that text. The seal removes those keys from
//! every link with the matcher's `source` that has a sealed end, or that was written
//! for a candidate of a sealed claim and moved since; a retracted link included. The
//! ids, the scores, the verdict and who decided stay, and so does every link that
//! somebody else wrote. The attestation made over the words goes with them.
//!
//! Migration 565 does the same for claims that were sealed before it.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_crypto::AgentSigner;
use epigraph_db::repos::edge_signature::EdgeSigningKey;
use epigraph_db::repos::match_candidate::{
    MatchCandidateRepo, DECLINED_BASIS_KEY, FAILED_BASIS_KEY, VERDICT_BASIS_KEY,
};
use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::{ClaimRepository, EdgeRepository, SupersedeActor, SupersedeTool};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const WORDS: &str = "both say the heron nests in March";

/// What the matcher writes on a link, with the notes an older binary copied.
fn written(source: &str) -> Value {
    json!({
        "source": source,
        "score": 0.8,
        "candidate_id": Uuid::from_u128(7),
        "decided_by": Uuid::from_u128(8),
        "verifier_verdict": "paraphrase",
        "verifier_rationale": WORDS,
        "features": {
            "cos": 0.5,
            VERDICT_BASIS_KEY: {"digest": "d"},
            DECLINED_BASIS_KEY: "d",
            FAILED_BASIS_KEY: {"digest": "d", "runs": 1},
        },
    })
}

/// The same link without the words and the digests.
fn cleared() -> Value {
    json!({
        "source": "cross_source_matcher",
        "score": 0.8,
        "candidate_id": Uuid::from_u128(7),
        "decided_by": Uuid::from_u128(8),
        "verifier_verdict": "paraphrase",
        "features": {"cos": 0.5},
    })
}

async fn link(pool: &PgPool, id: u128, a: Uuid, b: Uuid, props: &Value, retracted: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            properties, valid_to) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'CORROBORATES', $4, \
                 CASE WHEN $5 THEN now() END) RETURNING id",
    )
    .bind(Uuid::from_u128(id))
    .bind(a)
    .bind(b)
    .bind(props)
    .bind(retracted)
    .fetch_one(pool)
    .await
    .expect("a link")
}

async fn props(pool: &PgPool, id: Uuid) -> Value {
    sqlx::query_scalar("SELECT properties FROM edges WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("the link is there")
}

/// Take the seal route's lock, then seal.
async fn seal(conn: &mut PgConnection, group: Uuid, claim: Uuid) {
    PrivatizationRepository::lock_claims_for_seal_conn(conn, &[claim])
        .await
        .expect("the seal's lock");
    fixture::seal_bare_claim(conn, group, claim).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_the_matchers_words_off_the_links_of_the_claim(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "links").await;
    let mut claims = Vec::new();
    for i in 0..6 {
        claims.push(fixture::seed_group_claim(&pool, agent, group, &format!("claim {i}")).await);
    }
    let sealed = claims[0];
    let matcher = written("cross_source_matcher");
    let as_source = link(&pool, 1, sealed, claims[1], &matcher, false).await;
    let as_target = link(&pool, 2, claims[2], sealed, &matcher, false).await;
    let retracted = link(&pool, 3, sealed, claims[3], &matcher, true).await;
    let elsewhere = link(&pool, 4, claims[1], claims[2], &matcher, false).await;
    // The same keys, written by somebody else.
    let other = written("an agent");
    let by_an_agent = link(&pool, 5, sealed, claims[4], &other, false).await;
    // One key at a time: each alone is enough to be cleared.
    let mut alone = Vec::new();
    for (i, key) in [VERDICT_BASIS_KEY, DECLINED_BASIS_KEY, FAILED_BASIS_KEY]
        .into_iter()
        .enumerate()
    {
        let far = fixture::seed_group_claim(&pool, agent, group, &format!("far {key}")).await;
        let p = json!({"source": "cross_source_matcher", "features": {"cos": 0.5, key: "d"}});
        alone.push(link(&pool, 10 + i as u128, sealed, far, &p, false).await);
    }
    // `features` that is no object is left alone and does not fail the seal.
    let odd = json!({"source": "cross_source_matcher", "features": VERDICT_BASIS_KEY});
    let no_object = link(&pool, 20, sealed, claims[5], &odd, false).await;

    let mut conn = pool.acquire().await.expect("acquire");
    seal(&mut conn, group, sealed).await;

    for (what, id) in [
        ("the sealed claim is the source", as_source),
        ("the sealed claim is the target", as_target),
        ("the link is retracted", retracted),
    ] {
        assert_eq!(props(&pool, id).await, cleared(), "{what}");
    }
    for id in alone {
        assert_eq!(
            props(&pool, id).await,
            json!({"source": "cross_source_matcher", "features": {"cos": 0.5}}),
            "one note alone"
        );
    }
    assert_eq!(props(&pool, elsewhere).await, matcher, "no end is sealed");
    assert_eq!(props(&pool, by_an_agent).await, other, "not the matcher's");
    assert_eq!(props(&pool, no_object).await, odd, "features is a string");

    let again = MatchCandidateRepo::clear_words_of_sealed_conn(&mut conn, &[sealed])
        .await
        .expect("clear again");
    assert_eq!(again, 0, "a second run finds nothing to clear");
}

/// A candidate of the pair, and the link the matcher wrote for it, signed.
async fn matched(pool: &PgPool, agent: Uuid, a: Uuid, b: Uuid) -> Uuid {
    let signer = AgentSigner::from_bytes(&[0x58; 32]).expect("signer");
    let candidate: Uuid = sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
         VALUES (LEAST($1, $2), GREATEST($1, $2), 0.8, '{}', 'promoted') RETURNING id",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("a candidate");
    let mut properties = written("cross_source_matcher");
    properties["candidate_id"] = json!(candidate);
    let mut conn = pool.acquire().await.expect("acquire");
    let link = EdgeRepository::create_signed_conn(
        &mut conn,
        Some(EdgeSigningKey {
            signer: &signer,
            signer_id: agent,
        }),
        a,
        "claim",
        b,
        "claim",
        "CORROBORATES",
        Some(properties),
        None,
        None,
    )
    .await
    .expect("a signed link");
    assert_eq!(state(pool, link).await, (true, 3), "CONTROL: words, signed");
    link
}

/// Whether the link holds words, and how many parts of an attestation it has.
async fn state(pool: &PgPool, link: Uuid) -> (bool, i32) {
    let attested = sqlx::query_scalar(
        "SELECT num_nonnulls(signature, signer_id, content_hash) FROM edges WHERE id = $1",
    )
    .bind(link)
    .fetch_one(pool)
    .await
    .expect("the link is there");
    let p = props(pool, link).await;
    let words = p.get("verifier_rationale").is_some() || p["features"] != json!({"cos": 0.5});
    (words, attested)
}

async fn is_an_end(pool: &PgPool, link: Uuid, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT $2 IN (source_id, target_id) FROM edges WHERE id = $1")
        .bind(link)
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the link is there")
}

/// The matcher's links about four claims: one whose link stayed, one that was
/// superseded and one that was merged since, and one that stays open. The first
/// claim of a candidate is the lower id: `first` says for the superseded and the
/// merged claim whether it is that one.
struct Moved {
    group: Uuid,
    subjects: [Uuid; 3],
    links: Vec<Uuid>,
    open: Uuid,
}

async fn moved(pool: &PgPool, first: bool) -> Moved {
    let (agent, group) = fixture::seed_agent_with_group(pool, "moved").await;
    let mut claims = Vec::new();
    for i in 0..9 {
        claims.push(fixture::seed_group_claim(pool, agent, group, &format!("claim {i}")).await);
    }
    // Pairs 1-4 and 2-5 are the ones that move; each in the order asked for.
    for (subject, far) in [(1, 4), (2, 5)] {
        if (claims[subject] < claims[far]) != first {
            claims.swap(subject, far);
        }
    }
    let [stays, superseded, merged] = [claims[0], claims[1], claims[2]];
    let links = vec![
        matched(pool, agent, stays, claims[3]).await,
        matched(pool, agent, superseded, claims[4]).await,
        matched(pool, agent, merged, claims[5]).await,
    ];
    let open = matched(pool, agent, claims[6], claims[7]).await;
    for subject in [superseded, merged] {
        let is_first: bool = sqlx::query_scalar(
            "SELECT claim_a = $1 FROM match_candidates WHERE $1 IN (claim_a, claim_b)",
        )
        .bind(subject)
        .fetch_one(pool)
        .await
        .expect("one candidate");
        assert_eq!(is_first, first, "CONTROL: the side of the candidate");
    }
    ClaimRepository::supersede(
        pool,
        ClaimId::from_uuid(superseded),
        "what replaces it",
        TruthValue::clamped(0.8),
        "a later reading",
        SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    ClaimRepository::mark_duplicate(
        pool,
        ClaimId::from_uuid(merged),
        ClaimId::from_uuid(claims[8]),
    )
    .await
    .expect("merge");
    assert!(is_an_end(pool, links[0], stays).await);
    assert!(
        !is_an_end(pool, links[1], superseded).await,
        "CONTROL: moved"
    );
    assert!(!is_an_end(pool, links[2], merged).await, "CONTROL: moved");
    Moved {
        group,
        subjects: [stays, superseded, merged],
        links,
        open,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_link_that_moved_loses_the_words_about_the_first_claim_of_its_candidate(pool: PgPool) {
    loses_the_words(&pool, true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_link_that_moved_loses_the_words_about_the_second_claim_of_its_candidate(pool: PgPool) {
    loses_the_words(&pool, false).await;
}

async fn loses_the_words(pool: &PgPool, first: bool) {
    let m = moved(pool, first).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for (subject, link) in m.subjects.into_iter().zip(m.links) {
        assert!(state(pool, link).await.0, "CONTROL: words until the seal");
        seal(&mut conn, m.group, subject).await;
        assert_eq!(
            state(pool, link).await,
            (false, 0),
            "neither the words nor the attestation made over them"
        );
    }
    assert_eq!(state(pool, m.open).await, (true, 3), "about open claims");
}

fn repo_file(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The claims are sealed as a binary from before the change sealed them: with the
/// words still on the links.
#[sqlx::test(migrations = "../../migrations")]
async fn the_565_migration_clears_the_links_of_claims_sealed_before(pool: PgPool) {
    for first in [true, false] {
        clears_the_links_of_claims_sealed_before(&pool, first).await;
    }
}

async fn clears_the_links_of_claims_sealed_before(pool: &PgPool, first: bool) {
    let mut m = moved(pool, first).await;
    // Two more of the first claim's, which name no candidate: only the end says
    // that they are about it.
    let far = fixture::seed_agent_with_group(pool, "far").await;
    for sealed_is_source in [true, false] {
        let other = fixture::seed_group_claim(pool, far.0, far.1, "an open claim").await;
        let (a, b) = if sealed_is_source {
            (m.subjects[0], other)
        } else {
            (other, m.subjects[0])
        };
        let id = Uuid::new_v4().as_u128();
        let matcher = written("cross_source_matcher");
        m.links.push(link(pool, id, a, b, &matcher, false).await);
    }
    let mut conn = pool.acquire().await.expect("acquire");
    // Hidden from the seal by their `source`, and given it back after.
    let set_source = "UPDATE edges SET properties = jsonb_set(properties, '{source}', $2) \
                       WHERE id = ANY($1)";
    let keep = "SELECT array_agg(signature ORDER BY id) FROM edges WHERE id = ANY($1)";
    let before: Vec<Option<Vec<u8>>> = sqlx::query_scalar(keep)
        .bind(m.links.as_slice())
        .fetch_one(pool)
        .await
        .expect("signatures");
    for source in ["hidden", "cross_source_matcher"] {
        sqlx::query(set_source)
            .bind(m.links.as_slice())
            .bind(json!(source))
            .execute(pool)
            .await
            .expect("set the source");
        if source == "hidden" {
            for subject in m.subjects {
                seal(&mut conn, m.group, subject).await;
            }
        }
    }
    let after: Vec<Option<Vec<u8>>> = sqlx::query_scalar(keep)
        .bind(m.links.as_slice())
        .fetch_one(pool)
        .await
        .expect("signatures");
    assert_eq!(before, after, "CONTROL: the seal left them");

    let migration = repo_file("migrations/565_matcher_words_on_links_of_sealed_claims.sql");
    let undo = repo_file("docs/runbooks/565-undo.sql");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(&migration)
        .execute(&mut *tx)
        .await
        .expect("565 applies");
    let update = migration
        .rfind("UPDATE public.edges e")
        .expect("565's UPDATE");
    let again = sqlx::raw_sql(&migration[update..])
        .execute(&mut *tx)
        .await
        .expect("the UPDATE again");
    assert_eq!(again.rows_affected(), 0, "a second run changes no row");
    tx.commit().await.expect("commit");
    for run in ["565", "the undo"] {
        for &link in &m.links {
            assert_eq!(state(pool, link).await, (false, 0), "after {run}");
        }
        assert_eq!(state(pool, m.open).await, (true, 3), "after {run}");
        sqlx::raw_sql(&undo).execute(pool).await.expect("the undo");
    }
}

/// 565 refuses a login that row security filters: it would miss links in silence.
#[sqlx::test(migrations = "../../migrations")]
async fn the_565_migration_refuses_a_login_that_row_security_filters(pool: PgPool) {
    use sqlx::Connection;

    let m = moved(&pool, true).await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let migration = repo_file("migrations/565_matcher_words_on_links_of_sealed_claims.sql");
    let refused = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let mut tx = conn.begin().await.expect("begin");
        let out = sqlx::raw_sql(&migration).execute(&mut *tx).await;
        tx.rollback().await.expect("roll back");
        (conn, out)
    })
    .await
    .expect_err("565 refuses");
    let refused = refused.as_database_error().expect("its own refusal");
    assert_eq!(refused.code().as_deref(), Some("55000"));
    assert!(refused.message().starts_with("565: "), "{refused}");
    assert_eq!(state(&pool, m.links[0]).await, (true, 3), "nothing changed");
}
