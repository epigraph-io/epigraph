//! `PaperRepository::list_visible` and `list_visible_by_document_key` count
//! the papers they may list: `total` is of the rows the viewer reads, not of
//! the table.
//!
//! On the harness superuser, which bypasses row security, so the statements'
//! own predicates are the only thing that can keep another group's paper out.

mod viewer_fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::PaperRepository;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{seed_agent_with_group, world_group};

async fn paper(pool: &PgPool, doi: &str, title: &str, visibility: &str, owner: Uuid) {
    sqlx::query(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) VALUES ($1, $2, $3, $4)",
    )
    .bind(doi)
    .bind(title)
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed paper");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_paper_listing_counts_only_what_the_viewer_reads(pool: PgPool) {
    const DOI: &str = "10.9999/list.1";
    let (member, mine) = seed_agent_with_group(&pool, "papers-mine").await;
    let (_, theirs) = seed_agent_with_group(&pool, "papers-theirs").await;
    let world = world_group(&pool).await;
    paper(&pool, DOI, "public", "public", world).await;
    paper(&pool, DOI, "mine", "group", mine).await;
    paper(&pool, DOI, "theirs", "group", theirs).await;
    paper(&pool, "10.9999/list.2", "other theirs", "group", theirs).await;

    let viewer = Viewer::resolve(&pool, member).await.expect("viewer");
    let mut conn = pool.acquire().await.expect("conn");
    let all = PaperRepository::list_visible(&mut conn, &viewer, 10, 0)
        .await
        .expect("list");
    let keyed = PaperRepository::list_visible_by_document_key(&mut conn, &viewer, DOI, 10, 0)
        .await
        .expect("list by key");
    for (what, (rows, total)) in [("all", all), ("by key", keyed)] {
        let mut titles: Vec<&str> = rows.iter().filter_map(|r| r.title.as_deref()).collect();
        titles.sort_unstable();
        assert_eq!(titles, ["mine", "public"], "{what}: the rows");
        assert_eq!(total, 2, "{what}: the count");
    }
}
