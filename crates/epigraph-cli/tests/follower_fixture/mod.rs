//! Rows that no operator batch writes but that follow a row it does: the
//! `evidence_embeddings` of an evidence row (migration 449) and the
//! `provenance_log` rows about a claim, an evidence row, a trace or an edge
//! (migration 421).
//!
//! A test attaches one to EVERY parent of its fixture, so that whichever rows
//! a batch moves twice carry a follower too.

use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Follower {
    /// A vector on every evidence row.
    Vector,
    /// A provenance row about every claim, evidence row, trace and edge.
    Provenance,
}

/// Attach a follower of `kind` to every parent row, and check that each starts
/// on its parent's pair.
pub async fn attach_to_every_parent(pool: &PgPool, kind: Follower) {
    let attached = match kind {
        Follower::Vector => sqlx::query(
            "INSERT INTO evidence_embeddings (evidence_id, space_id, vector) \
             SELECT e.id, s.id, array_fill(0.5::real, ARRAY[s.dimension])::vector \
               FROM evidence e \
               JOIN embedding_spaces s ON s.id = '7275ad55-8832-471a-a56d-3ffe62e04846'",
        )
        .execute(pool)
        .await
        .expect("a vector on every evidence row")
        .rows_affected(),
        Follower::Provenance => {
            let client = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO oauth_clients (id, client_id, client_name, client_type, \
                                            allowed_scopes, granted_scopes, status, \
                                            created_at, updated_at) \
                 VALUES ($1, $1::text, 'follower-fixture', 'human', ARRAY['claims:write'], \
                         ARRAY['claims:write'], 'active', now(), now())",
            )
            .bind(client)
            .execute(pool)
            .await
            .expect("an oauth client");
            sqlx::query(
                "INSERT INTO provenance_log \
                   (record_type, record_id, action, submitted_by, principal_id, \
                    authorization_chain, authorization_type, content_hash, provenance_sig, \
                    token_jti, scopes_used) \
                 SELECT r.kind, r.id, 'create', $1, $1, \
                        ARRAY['00000000-0000-0000-0000-000000000001'::uuid], 'auto_policy', \
                        '\\x00'::bytea, '\\x'::bytea, gen_random_uuid(), ARRAY['claims:write'] \
                   FROM (SELECT 'claim' AS kind, id FROM claims \
                         UNION ALL SELECT 'evidence', id FROM evidence \
                         UNION ALL SELECT 'trace', id FROM reasoning_traces \
                         UNION ALL SELECT 'edge', id FROM edges) r",
            )
            .bind(client)
            .execute(pool)
            .await
            .expect("a provenance row about every record")
            .rows_affected()
        }
    };
    assert!(attached > 0, "PREMISE: the fixture has {kind:?} parents");
    assert_every_follower_carries_its_parent(pool, "PREMISE").await;
}

/// Every vector carries its evidence row's pair, and every provenance row its
/// record's (with an edge's co-owner).
pub async fn assert_every_follower_carries_its_parent(pool: &PgPool, when: &str) {
    let strays: Vec<String> = sqlx::query_scalar(
        "SELECT 'vector of evidence ' || e.id \
           FROM evidence_embeddings v JOIN evidence e ON e.id = v.evidence_id \
          WHERE (v.owner_group_id, v.visibility) IS DISTINCT FROM (e.owner_group_id, e.visibility) \
         UNION ALL \
         SELECT 'provenance of ' || p.record_type || ' ' || p.record_id \
           FROM provenance_log p \
           JOIN (SELECT 'claim' AS kind, id, owner_group_id AS o, visibility::text AS v, \
                        NULL::uuid AS co FROM claims \
                 UNION ALL SELECT 'evidence', id, owner_group_id, visibility::text, NULL \
                   FROM evidence \
                 UNION ALL SELECT 'trace', id, owner_group_id, visibility::text, NULL \
                   FROM reasoning_traces \
                 UNION ALL SELECT 'edge', id, owner_group_id, visibility::text, co_owner_group_id \
                   FROM edges) r ON r.kind = p.record_type AND r.id = p.record_id \
          WHERE (p.owner_group_id, p.visibility::text, p.co_owner_group_id) \
                IS DISTINCT FROM (r.o, r.v, r.co)",
    )
    .fetch_all(pool)
    .await
    .expect("read the followers beside their parents");
    assert!(strays.is_empty(), "{when}: {strays:?}");
}
