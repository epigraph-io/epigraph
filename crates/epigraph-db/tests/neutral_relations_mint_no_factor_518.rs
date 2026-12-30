//! A `refines` or `derived_from` edge mints no BP factor (migration 518), nor
//! does a `derives_from` one (migration 572).
//!
//! The mint is stated three times: `epigraph_mint_edge_factor` (the INSERT and
//! candidate-commit triggers), `REGENERATE_EDGE_FACTORS_SQL` (the dedup and
//! supersede cascades), and `mints_factor_sql` (the operator tools' "which
//! edges can hold a factor"). These tests hold all three to one answer for
//! every mapped relationship, so skipping one too many fails as well.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::factor::mints_factor_sql;
use epigraph_db::ClaimRepository;
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

/// Together, every relationship `edge_to_factor_type` maps to a factor type
/// (`the_lists_are_the_whole_mapping`).
const MINTS: &[&str] = &[
    "CORROBORATES",
    "corroborates",
    "same_as",
    "equivalent_to",
    "evidential_support",
    "variant_of",
    "definitional_variant_of",
    "analogous",
    "CONTRADICTS",
    "contradicts",
    "REFUTES",
    "refutes",
    "challenges",
    "supports",
    "SUPPORTS",
    "provides_evidence",
    "DERIVED_FROM",
    "specializes",
    "enables",
    "has_method_capability",
    "INFORMS",
];
const MINTS_NONE: &[&str] = &["refines", "derived_from", "derives_from", "decomposes_to"];

const MINT: &str = "public.epigraph_mint_edge_factor(public.edges)";
const BODY_417: &str = "f081aa665438adec8835ea4e416ce80a";
const BODY_518: &str = "4f078c39ab4c00dd74f30702db712fb1";

async fn edge(pool: &PgPool, source: Uuid, target: Uuid, rel: &str, state: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            candidate_state) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4::epigraph_candidate_state) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(rel)
    .bind(state)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed a {rel} edge: {e}"))
}

/// The relationships of the edges that hold a factor.
async fn factored(pool: &PgPool) -> BTreeSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT e.relationship::text FROM edges e \
           JOIN factors f ON f.properties->>'source_edge_id' = e.id::text",
    )
    .fetch_all(pool)
    .await
    .expect("read the factored edges")
    .into_iter()
    .collect()
}

fn set(rels: &[&str]) -> BTreeSet<String> {
    rels.iter().map(ToString::to_string).collect()
}

/// One edge per relationship out of one hub, each to its own claim.
async fn fan(pool: &PgPool, state: &str) -> (Uuid, Vec<Uuid>) {
    let (agent, _) = fixture::seed_agent_with_group(pool, "neutral-518").await;
    let hub = fixture::seed_public_claim(pool, agent, "neutral hub").await;
    let mut edges = Vec::new();
    for rel in MINTS.iter().chain(MINTS_NONE) {
        let leaf = fixture::seed_public_claim(pool, agent, &format!("neutral leaf {rel}")).await;
        edges.push(edge(pool, hub, leaf, rel, state).await);
    }
    (hub, edges)
}

/// A relationship the mapping gains must be put in one list or the other.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lists_are_the_whole_mapping(pool: PgPool) {
    let mapped: Vec<String> = sqlx::query_scalar(
        "SELECT r.m[1] FROM pg_proc p \
          CROSS JOIN LATERAL regexp_matches(p.prosrc, \
                 $$\\(\\s*'(\\w+)'(?:::\\w+)?\\s*,\\s*'\\w+'$$, 'g') AS r(m) \
          WHERE p.proname = 'edge_to_factor_type' \
            AND p.pronamespace = 'public'::regnamespace",
    )
    .fetch_all(&pool)
    .await
    .expect("read the mapping's source");
    assert_eq!(
        mapped.into_iter().collect::<BTreeSet<_>>(),
        set(&[MINTS, MINTS_NONE].concat())
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_insert_and_a_cascade_mint_for_the_same_relationships(pool: PgPool) {
    let (hub, edges) = fan(&pool, "committed").await;
    let mapped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges e CROSS JOIN LATERAL edge_to_factor_type(e.relationship) ft \
          WHERE ft.factor_type IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("read the mapping");
    assert_eq!(
        mapped,
        edges.len() as i64,
        "PREMISE: every relationship is still mapped, so only the skip decides"
    );
    assert_eq!(factored(&pool).await, set(MINTS), "the INSERT trigger");

    let stated: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT e.relationship::text FROM edges e WHERE {}",
        mints_factor_sql("e")
    ))
    .fetch_all(&pool)
    .await
    .expect("run the predicate");
    assert_eq!(
        stated.into_iter().collect::<BTreeSet<_>>(),
        set(MINTS),
        "the operator tools' predicate"
    );

    sqlx::query("DELETE FROM factors")
        .execute(&pool)
        .await
        .expect("clear the factors, as a retirement does");
    let mut conn = pool.acquire().await.expect("acquire");
    ClaimRepository::regenerate_superseded_edge_factors_conn(&mut conn, hub, &edges)
        .await
        .expect("regenerate");
    drop(conn);
    assert_eq!(factored(&pool).await, set(MINTS), "the cascades' re-mint");
}

#[sqlx::test(migrations = "../../migrations")]
async fn committing_a_candidate_mints_for_the_same_relationships(pool: PgPool) {
    let (_, edges) = fan(&pool, "candidate").await;
    assert!(factored(&pool).await.is_empty(), "PREMISE: all are staged");
    let (reviewer, _) = fixture::seed_agent_with_group(&pool, "neutral-518-reviewer").await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
        .bind(reviewer.to_string())
        .execute(&mut *tx)
        .await
        .expect("a decision names its principal");
    sqlx::query("UPDATE edges SET candidate_state = 'committed' WHERE id = ANY($1)")
        .bind(&edges)
        .execute(&mut *tx)
        .await
        .expect("commit the candidates");
    tx.commit().await.expect("commit");
    assert_eq!(factored(&pool).await, set(MINTS));
}

/// Before 518 a neutral edge took the pair's `(type, pair, frame)` slot, and a
/// `supports` edge written after it got no factor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_neutral_edge_leaves_the_slot_to_a_parallel_support(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "neutral-518-slot").await;
    let a = fixture::seed_public_claim(&pool, agent, "slot a").await;
    let b = fixture::seed_public_claim(&pool, agent, "slot b").await;
    edge(&pool, a, b, "refines", "committed").await;
    edge(&pool, a, b, "derived_from", "committed").await;
    edge(&pool, a, b, "derives_from", "committed").await;
    edge(&pool, a, b, "supports", "committed").await;
    assert_eq!(factored(&pool).await, set(&["supports"]));
}

/// (body md5, owner, whether the application role may call it).
async fn mint(pool: &PgPool) -> (String, String, bool) {
    sqlx::query_as(
        "SELECT md5(p.prosrc), pg_get_userbyid(p.proowner)::text, \
                has_function_privilege('epigraph_app', p.oid, 'EXECUTE') \
           FROM pg_proc p WHERE p.oid = to_regprocedure($1)",
    )
    .bind(MINT)
    .fetch_one(pool)
    .await
    .expect("pg_proc")
}

fn script(path: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Run a script that must be refused with `label` in the message.
async fn refused(pool: &PgPool, sql: &str, label: &str) {
    let mut conn = pool.acquire().await.expect("acquire");
    let err = sqlx::raw_sql(sql)
        .execute(&mut *conn)
        .await
        .expect_err("the precondition refuses another body");
    assert!(err.to_string().contains(label), "{err}");
    sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
}

/// The undo of 572 restores 518's body, owner and grants, and the mint with it;
/// 572 then applies again to exactly what it was. Each refuses the other's
/// state, and 518's undo waits for 572's.
#[sqlx::test(migrations = "../../migrations")]
async fn the_572_undo_restores_518s_mint_and_572_reapplies(pool: PgPool) {
    let up = script("migrations/572_derives_from_mints_no_factor.sql");
    let undo = script("docs/runbooks/572-undo.sql");
    let head = mint(&pool).await;
    assert_ne!(head.0, BODY_518, "PREMISE: 572 re-stated the mint");
    assert!(!head.2, "the application role may not call the mint");
    refused(&pool, &up, "572: ").await;
    refused(&pool, &script("docs/runbooks/518-undo.sql"), "518-undo: ").await;

    sqlx::raw_sql(&undo).execute(&pool).await.expect("the undo");
    assert_eq!(
        mint(&pool).await,
        (BODY_518.to_string(), head.1.clone(), false)
    );
    fan(&pool, "committed").await;
    assert_eq!(
        factored(&pool).await,
        set(&[MINTS, &["derives_from"]].concat()),
        "518's mint skips the two and the decomposition"
    );
    refused(&pool, &undo, "572-undo: ").await;

    sqlx::raw_sql(&up).execute(&pool).await.expect("572 again");
    assert_eq!(mint(&pool).await, head);
}

/// The undo restores 417's body, owner and grants, and the mint with it; 518
/// then applies again to exactly what it was. Each refuses the other's state.
#[sqlx::test(migrations = "../../migrations")]
async fn the_518_undo_restores_417s_mint_and_518_reapplies(pool: PgPool) {
    let up = script("migrations/518_neutral_relations_mint_no_factor.sql");
    let undo = script("docs/runbooks/518-undo.sql");
    sqlx::raw_sql(&script("docs/runbooks/572-undo.sql"))
        .execute(&pool)
        .await
        .expect("572 is undone first");
    let head = mint(&pool).await;
    assert_eq!(head.0, BODY_518);
    assert_ne!(head.0, BODY_417, "PREMISE: 518 re-stated the mint");
    assert!(!head.2, "the application role may not call the mint");
    refused(&pool, &up, "518: ").await;

    sqlx::raw_sql(&undo).execute(&pool).await.expect("the undo");
    assert_eq!(
        mint(&pool).await,
        (BODY_417.to_string(), head.1.clone(), false)
    );
    fan(&pool, "committed").await;
    assert_eq!(
        factored(&pool).await,
        set(&[MINTS, &["refines", "derived_from", "derives_from"]].concat()),
        "417's mint skips only the decomposition"
    );
    refused(&pool, &undo, "518-undo: ").await;

    sqlx::raw_sql(&up).execute(&pool).await.expect("518 again");
    assert_eq!(mint(&pool).await, head);
}
