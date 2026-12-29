#![cfg(feature = "db")]
//! # Why all three arms take an injected `pool`
//!
//! Each arm asserts EXACT counts against the neighborhood-expansion routes --
//! `edges.len() == 1`, `groups.len() == 1` -- and those counts are the property
//! under test: they encode induced-edge collapse and "no other nodes leak into
//! the expansion". Narrowing the route response to self-seeded ids would delete
//! exactly that property, so scoping to a unique key is not available here.
//!
//! All three used to open by truncating `neighborhood_edges`,
//! `claim_neighborhood_membership`, `graph_neighborhoods` and
//! `graph_cluster_runs` on a shared database -- so each arm destroyed the other
//! two's fixtures between their seed and their assert, which is the recorded
//! finding F-tests-depend-on-accumulated-shared-db-fixtures. They are converted
//! TOGETHER on purpose: leaving any one on the shared pool keeps its truncation
//! alive and re-breaks the converted siblings.
//!
//! `#[sqlx::test]` supplies the empty database the truncation was faking, so
//! every assertion below is unchanged. `spawn_app` builds its own pool from a
//! URL, so each arm passes `fixture::database_url_for(&pool)` -- the per-test
//! database's URL -- rather than the ambient `DATABASE_URL`, which would seed
//! one database and assert against another.
//!
//! # These arms lost their multi-threaded runtime, deliberately
//!
//! They were `#[tokio::test(flavor = "multi_thread")]`. `#[sqlx::test]` drives
//! the future through sqlx's `rt::test_block_on`, which builds a
//! CURRENT-THREAD Tokio runtime, so the axum server `spawn_app` spawns and the
//! reqwest client that drives it are now cooperatively scheduled on ONE thread.
//! That is fine today -- nothing in the request path blocks: there is no
//! `block_in_place`, `Handle::block_on` or `futures::executor::block_on`
//! anywhere in epigraph-api/db/engine `src/`, and `spawn_app` binds an
//! ephemeral port so there is no fixed-port contention. It is written down
//! because it is a PRECEDENT: the next shard converts the remaining
//! `flavor = "multi_thread"` arms in this package the same way, and the day a
//! handler grows a blocking call it will panic ("can call blocking only when
//! running on the multi-threaded runtime") or deadlock outright, with nothing
//! in that diff to explain why.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_compound_returns_compound_nodes_with_induced_edges(pool: PgPool) {
    let url = fixture::database_url_for(&pool).await;

    let agent_id = Uuid::parse_str("00000000-0000-0000-0000-0000000000bb").unwrap();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type) \
         VALUES ($1, decode(repeat('CC', 32), 'hex'), 'compound-test', 'system') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(agent_id)
    .execute(&pool)
    .await
    .unwrap();

    let run_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) VALUES ($1, 0, FALSE)",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();

    let theme_id = Uuid::new_v4();
    sqlx::query("INSERT INTO claim_themes (id, label, description, claim_count) VALUES ($1, 'CompoundTest', '', 0)")
        .bind(theme_id).execute(&pool).await.unwrap();

    // Helper closure to insert a claim row.
    async fn ins_claim(
        pool: &sqlx::PgPool,
        content: &str,
        agent: Uuid,
        theme: Option<Uuid>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let hash: Vec<u8> = id
            .as_bytes()
            .iter()
            .chain(id.as_bytes().iter())
            .copied()
            .collect();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, agent_id, pignistic_prob, theme_id) \
             VALUES ($1, $2, $3, $4, 0.5, $5)",
        )
        .bind(id)
        .bind(content)
        .bind(hash)
        .bind(agent)
        .bind(theme)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn ins_edge(pool: &sqlx::PgPool, src: Uuid, tgt: Uuid, rel: &str) {
        sqlx::query(
            "INSERT INTO edges (source_id, target_id, source_type, target_type, relationship) \
             VALUES ($1, $2, 'claim', 'claim', $3)",
        )
        .bind(src)
        .bind(tgt)
        .bind(rel)
        .execute(pool)
        .await
        .unwrap();
    }

    // Two compound parents, each decomposing to two atoms; one cross-compound atom-edge.
    let compound_a = ins_claim(&pool, "compound-A", agent_id, Some(theme_id)).await;
    let compound_b = ins_claim(&pool, "compound-B", agent_id, Some(theme_id)).await;
    let atom_a1 = ins_claim(&pool, "atom-a1", agent_id, Some(theme_id)).await;
    let atom_a2 = ins_claim(&pool, "atom-a2", agent_id, Some(theme_id)).await;
    let atom_b1 = ins_claim(&pool, "atom-b1", agent_id, Some(theme_id)).await;
    let atom_b2 = ins_claim(&pool, "atom-b2", agent_id, Some(theme_id)).await;

    ins_edge(&pool, compound_a, atom_a1, "decomposes_to").await;
    ins_edge(&pool, compound_a, atom_a2, "decomposes_to").await;
    ins_edge(&pool, compound_b, atom_b1, "decomposes_to").await;
    ins_edge(&pool, compound_b, atom_b2, "decomposes_to").await;

    // One cross-compound SUPPORTS atom edge (forward_strength 0.7).
    ins_edge(&pool, atom_a1, atom_b1, "SUPPORTS").await;

    // Seed one neighborhood that holds all 4 atoms.
    let nbr = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size, mean_betp, dominant_frame_id) \
         VALUES ($1, $2, $3, 'all-atoms', 4, NULL, NULL)"
    ).bind(nbr).bind(run_id).bind(theme_id).execute(&pool).await.unwrap();
    for atom in [atom_a1, atom_a2, atom_b1, atom_b2] {
        sqlx::query(
            "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(run_id)
        .bind(atom)
        .bind(nbr)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (addr, _shutdown) = common::spawn_app(&url).await;
    let resp = reqwest::Client::new()
        .get(format!(
            "http://{addr}/api/v1/graph/neighborhoods/{nbr}/expand?mode=compound"
        ))
        .header(
            "Authorization",
            format!("Bearer {}", common::test_bearer_token()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        200,
        "compound expand should return 200"
    );
    let body: Value = resp.json().await.unwrap();

    let nodes = body["nodes"].as_array().unwrap();
    let kinds: Vec<&str> = nodes.iter().map(|n| n["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == "compound").count(),
        2,
        "expected 2 compound nodes"
    );

    let induced = body["induced_edges"].as_array().unwrap();
    assert_eq!(
        induced.len(),
        1,
        "one cross-compound atom edge → one induced compound edge"
    );
    assert_eq!(induced[0]["relationship"].as_str().unwrap(), "SUPPORTS");
    assert!((induced[0]["strength"].as_f64().unwrap() - 0.7).abs() < 1e-9);
    assert_eq!(induced[0]["atom_edge_count"].as_i64().unwrap(), 1);

    let direct = body["direct_edges"].as_array().unwrap();
    assert_eq!(direct.len(), 0, "no direct compound-compound edges seeded");
}

#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_atomic_returns_atoms_and_compound_groups(pool: PgPool) {
    let url = fixture::database_url_for(&pool).await;

    let agent_id = Uuid::parse_str("00000000-0000-0000-0000-0000000000bb").unwrap();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type) \
         VALUES ($1, decode(repeat('CC', 32), 'hex'), 'atomic-test', 'system') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(agent_id)
    .execute(&pool)
    .await
    .unwrap();

    let run_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) VALUES ($1, 0, FALSE)",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();

    let theme_id = Uuid::new_v4();
    sqlx::query("INSERT INTO claim_themes (id, label, description, claim_count) VALUES ($1, 'AtomicTest', '', 0)")
        .bind(theme_id).execute(&pool).await.unwrap();

    async fn ins_claim(
        pool: &sqlx::PgPool,
        content: &str,
        agent: Uuid,
        theme: Option<Uuid>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let hash: Vec<u8> = id
            .as_bytes()
            .iter()
            .chain(id.as_bytes().iter())
            .copied()
            .collect();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, agent_id, pignistic_prob, theme_id) \
             VALUES ($1, $2, $3, $4, 0.5, $5)",
        )
        .bind(id)
        .bind(content)
        .bind(hash)
        .bind(agent)
        .bind(theme)
        .execute(pool)
        .await
        .unwrap();
        id
    }
    async fn ins_edge(pool: &sqlx::PgPool, src: Uuid, tgt: Uuid, rel: &str) {
        sqlx::query(
            "INSERT INTO edges (source_id, target_id, source_type, target_type, relationship) \
             VALUES ($1, $2, 'claim', 'claim', $3)",
        )
        .bind(src)
        .bind(tgt)
        .bind(rel)
        .execute(pool)
        .await
        .unwrap();
    }

    // One compound with two atom children + one truly-standalone (no decomposes_to in either direction).
    let compound_a = ins_claim(&pool, "compound-A", agent_id, Some(theme_id)).await;
    let atom_a1 = ins_claim(&pool, "atom-a1", agent_id, Some(theme_id)).await;
    let atom_a2 = ins_claim(&pool, "atom-a2", agent_id, Some(theme_id)).await;
    let standalone = ins_claim(&pool, "standalone", agent_id, Some(theme_id)).await;
    ins_edge(&pool, compound_a, atom_a1, "decomposes_to").await;
    ins_edge(&pool, compound_a, atom_a2, "decomposes_to").await;
    // One SUPPORTS edge between atoms inside the same compound (will appear in atomic-mode edges output).
    ins_edge(&pool, atom_a1, atom_a2, "SUPPORTS").await;

    // Seed neighborhood holding all three claim-level nodes (a1, a2, standalone).
    let nbr = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size, mean_betp, dominant_frame_id) \
         VALUES ($1, $2, $3, 'all-atoms', 3, NULL, NULL)"
    ).bind(nbr).bind(run_id).bind(theme_id).execute(&pool).await.unwrap();
    for atom in [atom_a1, atom_a2, standalone] {
        sqlx::query(
            "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(run_id)
        .bind(atom)
        .bind(nbr)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (addr, _shutdown) = common::spawn_app(&url).await;
    let resp = reqwest::Client::new()
        .get(format!(
            "http://{addr}/api/v1/graph/neighborhoods/{nbr}/expand?mode=atomic"
        ))
        .header(
            "Authorization",
            format!("Bearer {}", common::test_bearer_token()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();

    let nodes = body["nodes"].as_array().unwrap();
    assert_eq!(
        nodes.len(),
        3,
        "expected 3 atomic nodes (a1, a2, standalone)"
    );

    // Standalone has compound_id=null; both a1 and a2 have compound_id = compound_a.
    let mut compound_ids: Vec<Option<String>> = nodes
        .iter()
        .map(|n| n["compound_id"].as_str().map(String::from))
        .collect();
    compound_ids.sort();
    assert!(
        compound_ids.iter().any(|c| c.is_none()),
        "standalone should have compound_id=null"
    );
    let with_compound: Vec<&Option<String>> = compound_ids.iter().filter(|c| c.is_some()).collect();
    assert_eq!(
        with_compound.len(),
        2,
        "two atoms should have compound_id set"
    );

    let edges = body["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1, "expected one atom→atom SUPPORTS edge");
    assert_eq!(edges[0]["relationship"].as_str().unwrap(), "SUPPORTS");

    let groups = body["compound_groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1, "one compound group for compound-A");
    assert_eq!(
        groups[0]["compound_id"].as_str().unwrap(),
        compound_a.to_string()
    );
    let members = groups[0]["member_atom_ids"].as_array().unwrap();
    assert_eq!(
        members.len(),
        2,
        "compound-A has two atom members in this neighborhood"
    );
}

/// Regression coverage for the `structural_edges` CTE in `compound_response()`
/// (dev commits 195f521 "add structural_edges to community compound view" and
/// 6527e41 "GET /claims/:id/compound_neighborhood"). The companion compound test
/// above wires every atom to a single parent, so its `structural_edges` is always
/// empty — the *populated* path (shared-atom + shared-ancestor detection) shipped
/// untested while a live GUI consumer (`epigraph-gui` `src/api/queries.ts`) renders
/// it. This exercises BOTH UNION branches with data that must produce rows.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_compound_populates_structural_edges(pool: PgPool) {
    let url = fixture::database_url_for(&pool).await;

    let agent_id = Uuid::parse_str("00000000-0000-0000-0000-0000000000bb").unwrap();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type) \
         VALUES ($1, decode(repeat('CC', 32), 'hex'), 'compound-test', 'system') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(agent_id)
    .execute(&pool)
    .await
    .unwrap();

    let run_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) VALUES ($1, 0, FALSE)",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();

    let theme_id = Uuid::new_v4();
    sqlx::query("INSERT INTO claim_themes (id, label, description, claim_count) VALUES ($1, 'StructuralTest', '', 0)")
        .bind(theme_id).execute(&pool).await.unwrap();

    async fn ins_claim(
        pool: &sqlx::PgPool,
        content: &str,
        agent: Uuid,
        theme: Option<Uuid>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let hash: Vec<u8> = id
            .as_bytes()
            .iter()
            .chain(id.as_bytes().iter())
            .copied()
            .collect();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, agent_id, pignistic_prob, theme_id) \
             VALUES ($1, $2, $3, $4, 0.5, $5)",
        )
        .bind(id)
        .bind(content)
        .bind(hash)
        .bind(agent)
        .bind(theme)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn ins_edge(pool: &sqlx::PgPool, src: Uuid, tgt: Uuid, rel: &str) {
        sqlx::query(
            "INSERT INTO edges (source_id, target_id, source_type, target_type, relationship) \
             VALUES ($1, $2, 'claim', 'claim', $3)",
        )
        .bind(src)
        .bind(tgt)
        .bind(rel)
        .execute(pool)
        .await
        .unwrap();
    }

    // shared_atom branch: compounds A and B BOTH decompose_to the same atom.
    let compound_a = ins_claim(&pool, "struct-compound-A", agent_id, Some(theme_id)).await;
    let compound_b = ins_claim(&pool, "struct-compound-B", agent_id, Some(theme_id)).await;
    let atom_shared = ins_claim(&pool, "struct-atom-shared", agent_id, Some(theme_id)).await;
    ins_edge(&pool, compound_a, atom_shared, "decomposes_to").await;
    ins_edge(&pool, compound_b, atom_shared, "decomposes_to").await;

    // shared_ancestor branch: ancestor decomposes_to C and D; C and D each parent
    // a distinct atom that lands in the neighborhood (so C,D enter nbhd_compounds).
    let ancestor = ins_claim(&pool, "struct-ancestor", agent_id, Some(theme_id)).await;
    let compound_c = ins_claim(&pool, "struct-compound-C", agent_id, Some(theme_id)).await;
    let compound_d = ins_claim(&pool, "struct-compound-D", agent_id, Some(theme_id)).await;
    let atom_c = ins_claim(&pool, "struct-atom-c", agent_id, Some(theme_id)).await;
    let atom_d = ins_claim(&pool, "struct-atom-d", agent_id, Some(theme_id)).await;
    ins_edge(&pool, ancestor, compound_c, "decomposes_to").await;
    ins_edge(&pool, ancestor, compound_d, "decomposes_to").await;
    ins_edge(&pool, compound_c, atom_c, "decomposes_to").await;
    ins_edge(&pool, compound_d, atom_d, "decomposes_to").await;

    // Neighborhood membership holds ONLY the leaf atoms. The ancestor must NOT be a
    // member: nbhd_compounds = parents of member atoms, so if `ancestor` were a
    // member its children C,D would not be the ones detected as compounds.
    let nbr = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size, mean_betp, dominant_frame_id) \
         VALUES ($1, $2, $3, 'structural', 3, NULL, NULL)"
    ).bind(nbr).bind(run_id).bind(theme_id).execute(&pool).await.unwrap();
    for atom in [atom_shared, atom_c, atom_d] {
        sqlx::query(
            "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(run_id)
        .bind(atom)
        .bind(nbr)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (addr, _shutdown) = common::spawn_app(&url).await;
    let resp = reqwest::Client::new()
        .get(format!(
            "http://{addr}/api/v1/graph/neighborhoods/{nbr}/expand?mode=compound"
        ))
        .header(
            "Authorization",
            format!("Bearer {}", common::test_bearer_token()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        200,
        "compound expand should return 200"
    );
    let body: Value = resp.json().await.unwrap();

    let se = body["structural_edges"]
        .as_array()
        .expect("structural_edges present in response");
    assert_eq!(
        se.len(),
        2,
        "expected exactly one shared_atom (A,B) + one shared_ancestor (C,D) edge, got {se:?}"
    );

    // Match by UNORDERED endpoint set: the CTE emits LEAST/GREATEST over random UUIDs.
    let connects = |edge: &Value, x: Uuid, y: Uuid| -> bool {
        let s = edge["source"].as_str().unwrap().to_string();
        let t = edge["target"].as_str().unwrap().to_string();
        let (xs, ys) = (x.to_string(), y.to_string());
        (s == xs || t == xs) && (s == ys || t == ys)
    };

    let shared_atom = se
        .iter()
        .find(|e| e["kind"] == "shared_atom")
        .expect("a shared_atom structural edge");
    assert!(
        connects(shared_atom, compound_a, compound_b),
        "shared_atom edge must connect A and B, got {shared_atom:?}"
    );
    assert_eq!(
        shared_atom["atom_count"].as_i64().unwrap(),
        1,
        "A and B share exactly one atom"
    );

    let shared_anc = se
        .iter()
        .find(|e| e["kind"] == "shared_ancestor")
        .expect("a shared_ancestor structural edge");
    assert!(
        connects(shared_anc, compound_c, compound_d),
        "shared_ancestor edge must connect C and D, got {shared_anc:?}"
    );
    assert_eq!(
        shared_anc["atom_count"].as_i64().unwrap(),
        1,
        "C and D share exactly one common decomposes_to ancestor"
    );
}

/// Compounds under one parent are all linked to each other. The answer holds at
/// most `MAX_STRUCTURAL_EDGES` such links and says when it was cut.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhoods_expand_compound_bounds_its_structural_edges(pool: PgPool) {
    let url = fixture::database_url_for(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "structural-bound").await;
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) \
         VALUES (gen_random_uuid(), 0, FALSE) RETURNING run_id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (id, label) VALUES (gen_random_uuid(), 'bound') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (addr, _shutdown) = common::spawn_app(&url).await;

    // Siblings under one parent make a pair each: 100 make 4950, which fit; with
    // 45 + 3 + 1 + 1 more there are exactly as many as fit; 101 make 5050,
    // which do not.
    for (families, links, cut) in [
        (vec![100], 4950, false),
        (vec![100, 10, 3, 2, 2], 5000, false),
        (vec![101], 5000, true),
    ] {
        let siblings: usize = families.iter().sum();
        let near: Uuid = sqlx::query_scalar(
            "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size) \
             VALUES (gen_random_uuid(), $1, $2, 'bound', 1) RETURNING id",
        )
        .bind(run)
        .bind(theme)
        .fetch_one(&pool)
        .await
        .unwrap();
        let mut parents = Vec::new();
        for (p, size) in families.iter().enumerate() {
            let name = format!("bound parent {siblings}/{p}");
            let parent = fixture::seed_public_claim(&pool, agent, &name).await;
            parents.extend(vec![parent; *size]);
        }
        let (mut from, mut to) = (Vec::new(), Vec::new());
        let mut atoms = Vec::new();
        for (i, parent) in parents.into_iter().enumerate() {
            let name = format!("bound {siblings}/{i}");
            let compound = fixture::seed_public_claim(&pool, agent, &name).await;
            let atom = fixture::seed_public_claim(&pool, agent, &format!("{name} atom")).await;
            from.extend([parent, compound]);
            to.extend([compound, atom]);
            atoms.push(atom);
        }
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             SELECT s, 'claim', t, 'claim', 'decomposes_to' \
               FROM unnest($1::uuid[], $2::uuid[]) AS x(s, t)",
        )
        .bind(&from)
        .bind(&to)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
             SELECT $1, a, $2 FROM unnest($3::uuid[]) a",
        )
        .bind(run)
        .bind(near)
        .bind(&atoms)
        .execute(&pool)
        .await
        .unwrap();

        let resp = reqwest::Client::new()
            .get(format!(
                "http://{addr}/api/v1/graph/neighborhoods/{near}/expand?mode=compound"
            ))
            .header(
                "Authorization",
                format!("Bearer {}", common::test_bearer_token()),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["nodes"].as_array().unwrap().len(), siblings);
        assert_eq!(
            (
                body["structural_edges"].as_array().unwrap().len(),
                body["truncated"].as_bool().unwrap()
            ),
            (links, cut),
            "{families:?} siblings"
        );
    }
}
