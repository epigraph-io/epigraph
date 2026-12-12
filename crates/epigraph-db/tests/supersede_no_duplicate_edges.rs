//! Backlog c7b9d39f (second half): the Supersede cascade must not re-point an
//! edge onto the replacement when a live edge there already states the same
//! `(source, target, relationship)` fact.
//!
//! `link_epistemic` is idempotent on that triple (and, for a symmetric
//! relationship, on the unordered pair), matching the case-folded
//! relationships in either spelling. The cascade (`claim.rs::
//! migrate_superseded_edges`) checked nothing of the kind, so a link filed
//! against the replacement before the cascade ran (the cascade runs after the
//! act commits, or later in the deferred replay) ended up next to a moved copy
//! of the same fact: two live `A2 -qualifies-> B` rows.
//!
//! The duplicate the cascade does not move stays on the retired claim, as
//! history. The boundary pins `link_epistemic`'s rule exactly: a RETIRED edge
//! on the replacement does not block the move, and `REFINES` is a different
//! relationship from `refines` (only `supports`, `contradicts`,
//! `corroborates` and `refutes` are case-folded).
//!
//! Verified to fail with the `AND NOT EXISTS (...)` conjunct removed from
//! both statements of `migrate_superseded_edges`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{ClaimRepository, SupersedeActor, SupersedeTool};
use sqlx::PgPool;
use uuid::Uuid;

/// A public claim authored by `agent`, owned by `group`.
async fn claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("{content} {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// A claim-to-claim edge written on the harness, stored byte-exact.
async fn edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {relationship} edge: {e}"))
}

/// `(source_id, target_id)` of each edge in `ids`, in that order.
async fn ends(pool: &PgPool, ids: &[Uuid]) -> Vec<(Uuid, Uuid)> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(
            sqlx::query_as("SELECT source_id, target_id FROM edges WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("edge"),
        );
    }
    out
}

/// How many IN-FORCE edges `source -> target` carry `relationship`, in any
/// ASCII case.
async fn live_count(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND lower(relationship) = lower($3) \
            AND (valid_to IS NULL OR valid_to > now())",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("count")
}

/// The supersede act on the application role, stamped as `author`, committed.
async fn supersede_act(pool: &PgPool, author: Uuid, group: Uuid, old: Uuid) -> Uuid {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', $2, false), \
                    set_config('epigraph.writable_group_ids', $2, false)",
        )
        .bind(author.to_string())
        .bind(group.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let (new_id, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            &format!("a restatement of {old}"),
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(author, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("the author's supersede act on the application role");
        tx.commit().await.expect("commit");
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', '', false), \
                    set_config('epigraph.group_ids', '', false), \
                    set_config('epigraph.writable_group_ids', '', false)",
        )
        .execute(&mut *conn)
        .await
        .expect("unstamp");
        (conn, new_id)
    })
    .await
}

/// The Supersede cascade's edge half, on the maintenance role.
async fn cascade(pool: &PgPool, old: Uuid, new: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        ClaimRepository::migrate_superseded_edges_conn(&mut conn, old, new)
            .await
            .expect("supersede edge migration on the maintenance role");
        (conn, ())
    })
    .await;
}

/// The item's repro: `A -qualifies-> B`, A superseded by A2, and
/// `A2 -qualifies-> B` filed before the cascade ran. One live
/// `A2 -qualifies-> B` must remain, and the old row stays on A.
#[sqlx::test(migrations = "../../migrations")]
async fn outgoing_edge_already_live_on_the_replacement_is_not_duplicated(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "c7b9-out").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let c = claim_of(&pool, author, group, "C").await;
    let old_qualifies = edge(&pool, a, b, "qualifies").await;
    let control = edge(&pool, a, c, "qualifies").await;

    let a2 = supersede_act(&pool, author, group, a).await;
    let filed_on_a2 = edge(&pool, a2, b, "qualifies").await;
    cascade(&pool, a, a2).await;
    cascade(&pool, a, a2).await;

    assert_eq!(
        ends(&pool, &[control]).await,
        vec![(a2, c)],
        "an edge with no live twin on A2 still moves: the cascade ran"
    );
    assert_eq!(
        live_count(&pool, a2, b, "qualifies").await,
        1,
        "exactly one live A2 -qualifies-> B, as link_epistemic would leave it"
    );
    assert_eq!(
        ends(&pool, &[old_qualifies, filed_on_a2]).await,
        vec![(a, b), (a2, b)],
        "the old row stays on the retired A; the row filed on A2 is untouched"
    );
}

/// Incoming edges, and the boundary of the match: a case-folded spelling
/// (`SUPPORTS` vs `supports`) is the same fact, a retired twin is no twin, and
/// `REFINES` is not `refines`.
#[sqlx::test(migrations = "../../migrations")]
async fn incoming_twin_matches_link_epistemics_rule_exactly(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "c7b9-in").await;
    let a = claim_of(&pool, author, group, "A").await;
    let x = claim_of(&pool, author, group, "X").await;
    let y = claim_of(&pool, author, group, "Y").await;
    let z = claim_of(&pool, author, group, "Z").await;
    let folded = edge(&pool, x, a, "supports").await;
    let after_retired = edge(&pool, y, a, "elaborates").await;
    let other_case = edge(&pool, z, a, "REFINES").await;

    let a2 = supersede_act(&pool, author, group, a).await;
    edge(&pool, x, a2, "SUPPORTS").await;
    let retired = edge(&pool, y, a2, "elaborates").await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire the twin");
    edge(&pool, z, a2, "refines").await;
    cascade(&pool, a, a2).await;

    assert_eq!(
        ends(&pool, &[folded, after_retired, other_case]).await,
        vec![(x, a), (y, a2), (z, a2)],
        "X -supports-> A stays (a live SUPPORTS is the same fact); Y -elaborates-> A \
         moves (its twin is retired); Z -REFINES-> A moves (refines is another \
         relationship)"
    );
    assert_eq!(live_count(&pool, x, a2, "supports").await, 1);
}

/// A symmetric relationship is one fact over the unordered pair, as
/// `link_epistemic` files it: `B -corroborates-> A2` already states
/// `A -corroborates-> B` once A is replaced by A2.
#[sqlx::test(migrations = "../../migrations")]
async fn symmetric_twin_in_the_reverse_direction_blocks_the_move(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "c7b9-sym").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let c = claim_of(&pool, author, group, "C").await;
    let sym = edge(&pool, a, b, "corroborates").await;
    let directional = edge(&pool, a, c, "elaborates").await;

    let a2 = supersede_act(&pool, author, group, a).await;
    edge(&pool, b, a2, "corroborates").await;
    // A directional relationship's reverse is a different fact.
    edge(&pool, c, a2, "elaborates").await;
    cascade(&pool, a, a2).await;

    assert_eq!(
        ends(&pool, &[sym, directional]).await,
        vec![(a, b), (a2, c)],
        "A -corroborates-> B stays (B -corroborates-> A2 is the same fact); \
         A -elaborates-> C moves (C -elaborates-> A2 is not its twin)"
    );
}

/// A claim-to-claim edge declared private to `group` (`visibility = 'group'`):
/// the tenancy trigger keeps a declared narrowing on two public endpoints.
async fn private_edge(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
    group: Uuid,
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'claim', $2, 'claim', $3, 'group', $4) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .bind(group)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed private {relationship} edge: {e}"));
    let stored: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM edges WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read the seeded edge");
    assert_eq!(
        stored,
        ("group".to_string(), group),
        "fixture: the edge is private"
    );
    id
}

/// The twin check runs on the maintenance connection, which sees every group's
/// edges; `link_epistemic`'s probe runs on the caller's stamped transaction and
/// sees only what the caller may read. A twin only some of the moving edge's
/// readers can see does not state the fact to the others, so it must not keep
/// the edge on the retired claim: `A -qualifies-> B` (public) still moves past a
/// `A2 -qualifies-> B` private to an unrelated group. A twin with the moving
/// edge's own tenancy does block it: `A -refines-> B` and `A2 -refines-> B`,
/// both private to that group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_twin_the_moving_edges_readers_cannot_see_does_not_block_the_move(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "c7b9-ten").await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "c7b9-ten-other").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let public_qualifies = edge(&pool, a, b, "qualifies").await;
    let private_refines = private_edge(&pool, a, b, "refines", other).await;

    let a2 = supersede_act(&pool, author, group, a).await;
    let hidden_twin = private_edge(&pool, a2, b, "qualifies", other).await;
    let same_tenancy_twin = private_edge(&pool, a2, b, "refines", other).await;
    cascade(&pool, a, a2).await;

    assert_eq!(
        ends(&pool, &[public_qualifies, hidden_twin]).await,
        vec![(a2, b), (a2, b)],
        "the public A -qualifies-> B moves: its readers outside the other group \
         cannot see the private twin on A2; the twin is untouched"
    );
    let public_on_a2: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'qualifies' AND visibility::text = 'public' AND valid_to IS NULL",
    )
    .bind(a2)
    .bind(b)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(public_on_a2, 1, "public readers still see the fact on A2");
    assert_eq!(
        ends(&pool, &[private_refines, same_tenancy_twin]).await,
        vec![(a, b), (a2, b)],
        "a twin with the moving edge's own tenancy is the same fact to the same \
         readers: the private A -refines-> B stays on A"
    );
}
