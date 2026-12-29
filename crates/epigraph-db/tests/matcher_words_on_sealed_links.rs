//! A seal takes the cross-source matcher's words off the links of the claims it
//! seals.
//!
//! A link the matcher wrote copies the verifier's `verifier_rationale`, made from
//! both claims' text, into its properties, and older ones carry in `features` the
//! three notes that hold a digest of that text. The seal removes those keys from
//! every link with the matcher's `source` and a sealed end, a retracted link
//! included. The ids, the scores, the verdict and who decided stay, and so does
//! every link that somebody else wrote.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::match_candidate::{
    MatchCandidateRepo, DECLINED_BASIS_KEY, FAILED_BASIS_KEY, VERDICT_BASIS_KEY,
};
use epigraph_db::repos::privatization::PrivatizationRepository;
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
