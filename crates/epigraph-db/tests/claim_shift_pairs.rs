//! `ClaimRepository::shifted_pairs_among` (backlog 3e52ecff) and
//! `ClaimRepository::search_retired_lexical_scoped` (backlog 3ea542cf): the
//! two viewer-scoped reads `recall` adds.
//!
//! These run on the `#[sqlx::test]` superuser connection, where no row
//! security filters anything, so every "absent" below is the in-query viewer
//! predicate's work alone. The MCP tests run the same reads on the
//! application role.

use epigraph_db::repos::{RetiredLexicalScope, ShiftedPair};
use epigraph_db::visibility::Viewer;
use epigraph_db::ClaimRepository;
use sqlx::PgPool;
use uuid::Uuid;

mod viewer_fixture;
use viewer_fixture as fixture;

async fn shift(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'shifted_to') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("seed shifted_to edge")
}

async fn pairs(pool: &PgPool, viewer: &Viewer, ids: &[Uuid]) -> Vec<ShiftedPair> {
    let mut conn = pool.acquire().await.expect("acquire");
    ClaimRepository::shifted_pairs_among(&mut conn, viewer, ids)
        .await
        .expect("shifted_pairs_among")
}

/// Only pairs with both ends among the ids, in force, to a current target,
/// and over an edge the viewer may read.
#[sqlx::test(migrations = "../../migrations")]
async fn shifted_pairs_among_answers_readable_in_force_pairs_on_the_page_only(pool: PgPool) {
    let (member, group) = fixture::seed_agent_with_group(&pool, "shift-pairs-member").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "shift-pairs-outsider").await;
    let a = fixture::seed_public_claim(&pool, member, "a").await;
    let b = fixture::seed_public_claim(&pool, member, "b").await;
    let c = fixture::seed_public_claim(&pool, member, "c").await;
    let d = fixture::seed_public_claim(&pool, member, "d").await;
    let off_page = fixture::seed_public_claim(&pool, member, "off page").await;
    let retired = fixture::seed_public_claim(&pool, member, "retired").await;
    let retracted_to = fixture::seed_public_claim(&pool, member, "retracted").await;
    let hidden_to = fixture::seed_public_claim(&pool, member, "hidden").await;

    shift(&pool, a, b).await;
    shift(&pool, b, off_page).await;
    shift(&pool, c, retired).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire the target");
    let retracted = shift(&pool, d, retracted_to).await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 second' WHERE id = $1")
        .bind(retracted)
        .execute(&pool)
        .await
        .expect("retract the edge");
    let hidden = shift(&pool, c, hidden_to).await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(hidden)
    .bind(group)
    .execute(&pool)
    .await
    .expect("narrow the edge to the member's group");

    let page = [a, b, c, d, retired, retracted_to, hidden_to];
    let outsider_v = Viewer::resolve(&pool, outsider).await.expect("outsider");
    assert_eq!(
        pairs(&pool, &outsider_v, &page).await,
        vec![ShiftedPair {
            source_id: a,
            target_id: b
        }],
        "only the readable, in-force pair to a current target with both ends on the page"
    );

    let member_v = Viewer::resolve(&pool, member).await.expect("member");
    let mine = pairs(&pool, &member_v, &page).await;
    assert!(
        mine.contains(&ShiftedPair {
            source_id: c,
            target_id: hidden_to
        }),
        "CALIBRATION: the member reads its group's edge, or the outsider's absence proves \
         nothing: {mine:?}"
    );
    assert_eq!(mine.len(), 2, "{mine:?}");
    assert!(
        pairs(&pool, &member_v, &[a]).await.is_empty(),
        "one id, no pair"
    );
}

async fn retired_ids(pool: &PgPool, viewer: &Viewer, scope: RetiredLexicalScope<'_>) -> Vec<Uuid> {
    let mut conn = pool.acquire().await.expect("acquire");
    let mut ids: Vec<Uuid> =
        ClaimRepository::search_retired_lexical_scoped(&mut conn, viewer, "brindlewort", scope, 50)
            .await
            .expect("search")
            .into_iter()
            .map(|h| h.id)
            .collect();
    ids.sort();
    ids
}

/// Each scope field narrows the retired lexical search on its own.
#[sqlx::test(migrations = "../../migrations")]
async fn search_retired_lexical_scoped_applies_each_scope_field(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "retired-scope").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "retired-scope-other").await;
    let tagged = fixture::seed_public_claim(&pool, agent, "brindlewort retired tagged").await;
    let by_other = fixture::seed_public_claim(&pool, other, "brindlewort retired other").await;
    let old = fixture::seed_public_claim(&pool, agent, "brindlewort retired old").await;
    sqlx::query("UPDATE claims SET labels = ARRAY['scope-tag'] WHERE id = $1")
        .bind(tagged)
        .execute(&pool)
        .await
        .expect("tag");
    sqlx::query("UPDATE claims SET created_at = now() - interval '30 days' WHERE id = $1")
        .bind(old)
        .execute(&pool)
        .await
        .expect("age");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = ANY($1)")
        .bind(vec![tagged, by_other, old])
        .execute(&pool)
        .await
        .expect("retire");
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let found = |scope: RetiredLexicalScope<'static>| retired_ids(&pool, &viewer, scope);
    let sorted = |mut v: Vec<Uuid>| {
        v.sort();
        v
    };

    assert_eq!(
        found(RetiredLexicalScope::default()).await,
        sorted(vec![tagged, by_other, old]),
        "CALIBRATION: unscoped finds all three"
    );
    static TAGS: std::sync::LazyLock<Vec<String>> =
        std::sync::LazyLock::new(|| vec!["scope-tag".to_string()]);
    assert_eq!(
        found(RetiredLexicalScope {
            tags: Some(TAGS.as_slice()),
            ..Default::default()
        })
        .await,
        vec![tagged]
    );
    assert_eq!(
        found(RetiredLexicalScope {
            agent_id: Some(other),
            ..Default::default()
        })
        .await,
        vec![by_other]
    );
    assert_eq!(
        found(RetiredLexicalScope {
            since: Some(chrono::Utc::now() - chrono::Duration::days(1)),
            ..Default::default()
        })
        .await,
        sorted(vec![tagged, by_other])
    );
    assert_eq!(
        found(RetiredLexicalScope {
            theme_id: Some(Uuid::new_v4()),
            ..Default::default()
        })
        .await,
        Vec::<Uuid>::new(),
        "an unknown theme matches nothing"
    );
}
