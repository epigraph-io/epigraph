//! `FactorRepository::in_force_alternative_sets` follows only what the sheaf
//! scan may let explain a shortfall: committed `alternative_of` edges in force,
//! between current claims the viewer reads. One set per way of falling out, beside a
//! three-member set that must come back whole.
//!
//! `FactorRepository::bp_alternative_sets`, the same relation as belief
//! propagation reads it, answers by the same rule: a claim that is retired,
//! or that waits for a decision or was refused one, is nobody's rival.

use epigraph_db::repos::factor::FactorRepository;
use sqlx::PgPool;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

/// `alternative_of` edges chaining `claims` in order.
async fn chain(pool: &PgPool, claims: &[Uuid]) -> Vec<Uuid> {
    let mut edges = Vec::new();
    for pair in claims.windows(2) {
        edges.push(
            sqlx::query_scalar(
                "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
                 VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'alternative_of') RETURNING id",
            )
            .bind(pair[0])
            .bind(pair[1])
            .fetch_one(pool)
            .await
            .expect("alternative_of edge"),
        );
    }
    edges
}

async fn public_claims<const N: usize>(pool: &PgPool, agent: Uuid, tag: &str) -> [Uuid; N] {
    let mut ids = [Uuid::nil(); N];
    for (i, id) in ids.iter_mut().enumerate() {
        *id = fixture::seed_public_claim(pool, agent, &format!("{tag} {i}")).await;
    }
    ids
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_in_force_links_between_current_readable_claims_make_a_set(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "alt-sets").await;

    // Whole: reached through the middle member.
    let whole: [Uuid; 3] = public_claims(&pool, agent, "whole").await;
    chain(&pool, &whole).await;

    let withdrawn: [Uuid; 2] = public_claims(&pool, agent, "withdrawn").await;
    let link = chain(&pool, &withdrawn).await[0];
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 day' WHERE id = $1")
        .bind(link)
        .execute(&pool)
        .await
        .expect("withdraw the link");

    // A link due to lapse later is still in force.
    let lapsing: [Uuid; 2] = public_claims(&pool, agent, "lapsing").await;
    let link = chain(&pool, &lapsing).await[0];
    sqlx::query("UPDATE edges SET valid_to = now() + interval '1 day' WHERE id = $1")
        .bind(link)
        .execute(&pool)
        .await
        .expect("date the link");

    // A retired middle member joins nothing.
    let retired: [Uuid; 3] = public_claims(&pool, agent, "retired").await;
    chain(&pool, &retired).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired[1])
        .execute(&pool)
        .await
        .expect("retire the middle member");

    // Nor does a member the viewer cannot read, even over public links.
    let [left, right]: [Uuid; 2] = public_claims(&pool, agent, "private").await;
    let hidden = fixture::seed_group_claim(&pool, agent, group, "private middle").await;
    for link in chain(&pool, &[left, hidden, right]).await {
        sqlx::query(
            "UPDATE edges SET visibility = 'public', \
                    owner_group_id = '00000000-0000-0000-0000-000000000000', \
                    co_owner_group_id = NULL \
              WHERE id = $1",
        )
        .bind(link)
        .execute(&pool)
        .await
        .expect("publish the link");
    }

    // Nor does a link the viewer cannot read, between two public claims.
    let unseen: [Uuid; 2] = public_claims(&pool, agent, "unseen").await;
    let link = chain(&pool, &unseen).await[0];
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(link)
    .bind(group)
    .execute(&pool)
    .await
    .expect("hide the link");

    // Nor does a link nobody has decided on, or one that was rejected.
    let proposed: [Uuid; 2] = public_claims(&pool, agent, "proposed").await;
    let rejected: [Uuid; 2] = public_claims(&pool, agent, "rejected").await;
    for (pair, reject) in [(proposed, false), (rejected, true)] {
        let mut tx = pool.begin().await.expect("begin");
        let link: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, candidate_state) \
             VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'alternative_of', 'candidate') \
             RETURNING id",
        )
        .bind(pair[0])
        .bind(pair[1])
        .fetch_one(&mut *tx)
        .await
        .expect("a candidate link");
        if reject {
            sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
                .bind(agent.to_string())
                .execute(&mut *tx)
                .await
                .expect("who decides");
            sqlx::query(
                "UPDATE edges SET candidate_state = 'rejected', candidate_reason = 'r' \
                  WHERE id = $1",
            )
            .bind(link)
            .execute(&mut *tx)
            .await
            .expect("reject the link");
        }
        tx.commit().await.expect("commit");
    }

    let ids = [
        proposed[0],
        rejected[0],
        whole[0],
        withdrawn[0],
        withdrawn[1],
        lapsing[0],
        retired[0],
        retired[2],
        left,
        right,
        unseen[0],
        unseen[1],
    ];
    let viewer = fixture::public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("connection");
    let mut got = FactorRepository::in_force_alternative_sets(&mut conn, &viewer, &ids)
        .await
        .expect("alternative sets");
    got.sort();
    let mut rest = vec![whole[1], whole[2]];
    rest.sort();
    let mut want = vec![(whole[0], rest), (lapsing[0], vec![lapsing[1]])];
    want.sort();
    assert_eq!(got, want);
}

/// Insert a claim that waits for a decision.
async fn waiting_claim(pool: &PgPool, agent: Uuid, tag: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (id, content, content_hash, agent_id, visibility, owner_group_id, \
                             candidate_state) \
         VALUES (gen_random_uuid(), $1, sha256(convert_to($1, 'UTF8')), $2, 'public', \
                 '00000000-0000-0000-0000-000000000000', 'candidate') RETURNING id",
    )
    .bind(tag)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("a claim that waits for a decision")
}

/// Decide a waiting row of `table` against it.
async fn reject(pool: &PgPool, table: &str, id: Uuid, by: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
        .bind(by.to_string())
        .execute(&mut *tx)
        .await
        .expect("who decides");
    sqlx::query(&format!(
        "UPDATE {table} SET candidate_state = 'rejected', candidate_reason = 'r' WHERE id = $1"
    ))
    .bind(id)
    .execute(&mut *tx)
    .await
    .expect("reject");
    tx.commit().await.expect("commit");
}

/// Belief propagation's reader: each claim that is not in force is asked for
/// beside its rival (so both ends of the pair are seeds), and once more as the
/// middle of a chain (so that it joins two claims in force).
#[sqlx::test(migrations = "../../migrations")]
async fn propagation_counts_only_claims_and_links_in_force_as_rivals(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "bp-alt-sets").await;

    let whole: [Uuid; 3] = public_claims(&pool, agent, "bp whole").await;
    chain(&pool, &whole).await;

    let mut ids = whole.to_vec();
    for state in ["retired", "waiting", "rejected"] {
        let [a, left, right]: [Uuid; 3] = public_claims(&pool, agent, &format!("bp {state}")).await;
        for (claims, tag) in [(vec![a], "rival"), (vec![left, right], "middle")] {
            let tag = format!("bp {state} {tag}");
            let out = if state == "retired" {
                fixture::seed_public_claim(&pool, agent, &tag).await
            } else {
                waiting_claim(&pool, agent, &tag).await
            };
            for claim in &claims {
                chain(&pool, &[*claim, out]).await;
            }
            match state {
                "retired" => {
                    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
                        .bind(out)
                        .execute(&pool)
                        .await
                        .expect("retire");
                }
                "rejected" => reject(&pool, "claims", out, agent).await,
                _ => {}
            }
            ids.push(out);
            ids.extend(claims);
        }
    }

    // A link between two claims in force that waits, or that was rejected.
    for refused in [false, true] {
        let pair: [Uuid; 2] = public_claims(&pool, agent, &format!("bp link {refused}")).await;
        let link: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, candidate_state) \
             VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'alternative_of', 'candidate') \
             RETURNING id",
        )
        .bind(pair[0])
        .bind(pair[1])
        .fetch_one(&pool)
        .await
        .expect("a link that waits");
        if refused {
            reject(&pool, "edges", link, agent).await;
        }
        ids.extend(pair);
    }

    let viewer = fixture::public_viewer(&pool).await;
    let mut conn = pool.acquire().await.expect("connection");
    let got: std::collections::BTreeMap<Uuid, Vec<Uuid>> =
        FactorRepository::bp_alternative_sets(&mut conn, &viewer, &ids)
            .await
            .expect("alternative sets")
            .into_iter()
            .collect();
    let want: std::collections::BTreeMap<Uuid, Vec<Uuid>> = whole
        .iter()
        .map(|claim| {
            let mut rest: Vec<Uuid> = whole.iter().copied().filter(|c| c != claim).collect();
            rest.sort();
            (*claim, rest)
        })
        .collect();
    assert_eq!(got, want);
}
