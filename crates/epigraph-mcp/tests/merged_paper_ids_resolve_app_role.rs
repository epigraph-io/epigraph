//! A paper id that was merged into another copy of its document (migration
//! 406) still answers in `get_neighborhood` and `traverse`, for a caller who
//! may read both copies (backlog 34864fb5).
//!
//! Before, both tools read edges by the id they were given. The merge moves
//! every edge to the surviving paper, so an id a caller had kept answered as
//! if the paper had never existed.
//!
//! * A member of the merged copy's group gets the surviving paper's answer,
//!   with `resolved_from` naming the id it asked for.
//! * A stranger, and a caller who reads the merged copy but not the surviving
//!   one, get exactly the answer for an unknown id.
//! * `countersign_authorship` acts on the surviving paper in the same way.
//! * After the merge is reverted the old id answers for itself again.
//!
//! Both server pools are `epigraph_app` (row security enforced); the harness
//! superuser only seeds rows, reverts the merge and reads state back.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools;
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// The server under test and the app-role pool its tools read through.
async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, ScopedPool) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x48; 32]).expect("signer");
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    let server = EpiGraphMcpFull::new(plain, signer, embedder, /* read_only */ false)
        .with_scoped_pool(scoped.clone());
    (server, scoped)
}

fn json_of(result: &CallToolResult) -> Value {
    match result.content.first().expect("content") {
        ContentBlock::Text(t) => serde_json::from_str(&t.text).expect("json"),
        other => panic!("expected text, got {other:?}"),
    }
}

async fn near(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid) -> Value {
    let params = serde_json::from_value(json!({"node_id": id})).expect("params");
    json_of(
        &tools::graph::get_neighborhood(server, viewer, params)
            .await
            .expect("get_neighborhood"),
    )
}

async fn walk(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid) -> Value {
    let params = serde_json::from_value(json!({"start_id": id})).expect("params");
    json_of(
        &tools::graph::traverse(server, viewer, params)
            .await
            .expect("traverse"),
    )
}

/// Both tools answer `viewer` about `id` exactly as about an id that names
/// nothing.
async fn assert_unknown(server: &EpiGraphMcpFull, viewer: &Viewer, id: Uuid, who: &str) {
    let ghost = Uuid::new_v4();
    let as_ghost = |v: Value| v.to_string().replace(&id.to_string(), &ghost.to_string());
    assert_eq!(
        as_ghost(near(server, viewer, id).await),
        near(server, viewer, ghost).await.to_string(),
        "get_neighborhood, {who}"
    );
    assert_eq!(
        as_ghost(walk(server, viewer, id).await),
        walk(server, viewer, ghost).await.to_string(),
        "traverse, {who}"
    );
}

/// `answer` without `resolved_from`, which must hold `asked`.
fn resolved(mut answer: Value, asked: Uuid) -> Value {
    let from = answer
        .as_object_mut()
        .expect("object")
        .remove("resolved_from");
    assert_eq!(from, Some(json!(asked)), "{answer}");
    answer
}

/// `by`'s ingest named `person` on `paper` without speaking for them: a
/// pending authorship, through the document walk's own writer.
async fn pending_naming(pool: &PgPool, by: Uuid, person: Uuid, paper: Uuid) -> Uuid {
    let mut conn = pool.acquire().await.expect("conn");
    epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut conn,
        None,
        "ingest_document",
        by,
        person,
        "agent",
        paper,
        "paper",
        "authored",
        Some(json!({"pending_countersign": true, "ingested_by": by.to_string()})),
    )
    .await
    .expect("pending naming")
    .0
    .id
}

/// `countersign_authorship(confirm)` as `viewer`.
async fn confirm(server: &EpiGraphMcpFull, viewer: &Viewer, paper: Uuid) -> Value {
    let params =
        serde_json::from_value(json!({"paper_id": paper, "decision": "confirm"})).expect("params");
    json_of(
        &tools::agent_lookup::countersign_authorship(server, viewer, params)
            .await
            .expect("countersign_authorship"),
    )
}

async fn paper(pool: &PgPool, doi: &str, vis: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, $1, $2, $3) RETURNING id",
    )
    .bind(doi)
    .bind(vis)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("paper")
}

/// A plain edge, its tenancy stamped by the insert trigger.
async fn edge(pool: &PgPool, src: (Uuid, &str), tgt: (Uuid, &str), relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("edge")
}

/// The one live merge of `merged`, which must be into `survivor`.
async fn live_merge(pool: &PgPool, merged: Uuid, survivor: Uuid) -> Uuid {
    let (id, into): (Uuid, Uuid) = sqlx::query_as(
        "SELECT id, merged_into FROM paper_merges \
          WHERE merged_paper_id = $1 AND reverted_at IS NULL",
    )
    .bind(merged)
    .fetch_one(pool)
    .await
    .expect("CALIBRATION: the act merged the copy");
    assert_eq!(into, survivor);
    id
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_merged_papers_old_id_resolves_for_its_group_until_the_merge_is_reverted(pool: PgPool) {
    let (server, scoped) = app_role_server(&pool).await;
    let (agent, home) = fixture::seed_human_operator(&pool, "merged-id-member").await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "merged-id-other").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "merged-id-stranger").await;
    let member = Viewer::resolve(&pool, agent).await.expect("member");
    let stranger = Viewer::resolve(&pool, stranger).await.expect("stranger");

    let doi = "10.9999/merged-id";
    let survivor = paper(&pool, doi, "public", other_group).await;
    let old = paper(&pool, doi, "group", home).await;
    let open = fixture::seed_public_claim(&pool, other, "the public copy's finding").await;
    edge(&pool, (survivor, "paper"), (open, "claim"), "asserts").await;
    let own = fixture::seed_group_claim(&pool, agent, home, "the private copy's finding").await;
    let asserts = edge(&pool, (old, "paper"), (own, "claim"), "asserts").await;
    let naming = pending_naming(&pool, other, agent, old).await;

    let near_before = near(&server, &member, old).await;
    let walk_before = walk(&server, &member, old).await;
    assert_eq!(near_before["node_id"], json!(old), "{near_before}");
    assert!(
        near_before.to_string().contains(&asserts.to_string()),
        "{near_before}"
    );
    assert_eq!(walk_before["nodes"][1]["id"], json!(own), "{walk_before}");
    assert!(
        near_before.get("resolved_from").is_none() && walk_before.get("resolved_from").is_none(),
        "a paper that was not merged is not resolved: {near_before} {walk_before}"
    );
    assert_unknown(&server, &stranger, old, "a stranger before the merge").await;

    let mut tx = scoped
        .begin_as(&member)
        .await
        .expect("member's transaction");
    sqlx::query("SELECT * FROM public.epigraph_publicize_claims($1, 'open it up')")
        .bind(vec![own])
        .execute(&mut *tx)
        .await
        .expect("publicize");
    tx.commit().await.expect("commit");
    let merge = live_merge(&pool, old, survivor).await;

    let direct = near(&server, &member, survivor).await;
    assert_eq!(
        direct["edge_count"], 3,
        "both copies' findings and the naming: {direct}"
    );
    assert!(direct.get("resolved_from").is_none(), "{direct}");
    assert_eq!(
        resolved(near(&server, &member, old).await, old),
        direct,
        "the old id answers with the surviving paper's neighborhood"
    );
    let direct = walk(&server, &member, survivor).await;
    assert_eq!(direct["start_id"], json!(survivor), "{direct}");
    assert_eq!(direct["nodes"].as_array().map(Vec::len), Some(3));
    assert!(direct.get("resolved_from").is_none(), "{direct}");
    assert_eq!(
        resolved(walk(&server, &member, old).await, old),
        direct,
        "the old id walks from the surviving paper"
    );

    assert_eq!(
        near(&server, &stranger, survivor).await["edge_count"],
        3,
        "control: the stranger reads the surviving paper by its own id"
    );
    assert_unknown(&server, &stranger, old, "a stranger after the merge").await;

    let signed = resolved(confirm(&server, &member, old).await, old);
    assert_eq!(signed["paper_id"], json!(survivor), "{signed}");
    assert_eq!(signed["changed"][0]["edge_id"], json!(naming), "{signed}");
    let ghost = Uuid::new_v4();
    assert_eq!(
        confirm(&server, &stranger, old)
            .await
            .to_string()
            .replace(&old.to_string(), &ghost.to_string()),
        confirm(&server, &stranger, ghost).await.to_string(),
        "a stranger countersigning the old id gets the unknown-id answer"
    );

    sqlx::query("SELECT public.epigraph_revert_paper_merge($1, 'different_documents')")
        .bind(merge)
        .execute(&pool)
        .await
        .expect("revert");
    assert_eq!(
        near(&server, &member, old).await,
        near_before,
        "after a revert the old id answers for itself"
    );
    assert_eq!(walk(&server, &member, old).await, walk_before);
    assert_unknown(&server, &stranger, old, "a stranger after the revert").await;
}

/// A share merges the copy into a team's row. A caller who can read the merged
/// copy but not (any longer) the team's is not told where it went.
#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_who_cannot_read_the_surviving_paper_gets_the_unknown_answer(pool: PgPool) {
    let (server, scoped) = app_role_server(&pool).await;
    let (agent, home) = fixture::seed_human_operator(&pool, "merged-id-sharer").await;
    let (admin, _) = fixture::seed_human_operator(&pool, "merged-id-team-admin").await;
    let team = fixture::verb_team_group(&pool, "merged-id-team", admin).await;
    fixture::verb_team_group_add(&pool, team, agent, "writer").await;
    let in_both = Viewer::resolve(&pool, agent).await.expect("viewer");

    let doi = "10.9999/merged-id-team";
    let survivor = paper(&pool, doi, "group", team).await;
    let old = paper(&pool, doi, "group", home).await;
    let claim = fixture::seed_group_claim(&pool, agent, home, "a draft finding").await;
    edge(&pool, (old, "paper"), (claim, "claim"), "asserts").await;

    let mut tx = scoped.begin_as(&in_both).await.expect("transaction");
    sqlx::query("SELECT * FROM public.epigraph_share_claims_with_team($1, $2, 'share it')")
        .bind(vec![claim])
        .bind(team)
        .execute(&mut *tx)
        .await
        .expect("share");
    tx.commit().await.expect("commit");
    live_merge(&pool, old, survivor).await;
    assert_eq!(
        resolved(near(&server, &in_both, old).await, old)["node_id"],
        json!(survivor),
        "control: a reader of both rows is resolved"
    );

    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(team)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("leave the team");
    let home_only = Viewer::resolve(&pool, agent).await.expect("viewer");
    let groups = home_only.group_bind().expect("scoped viewer");
    assert!(
        groups.contains(&home) && !groups.contains(&team),
        "CALIBRATION: reads the merged row's group only: {groups:?}"
    );
    assert_unknown(&server, &home_only, old, "a reader of the merged row only").await;
}
